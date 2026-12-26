// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestResponseReviewActivation(t *testing.T) {
	const (
		runtimeRole        = "kaname_runtime"
		database           = "kaname"
		databaseOID uint32 = 100
		tableOID    uint32 = 101
		before             = "113"
		after              = "114"
	)
	postmaster := time.UnixMicro(200)
	previousFingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, before, postmaster, "", 0)
	reviewFingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, before+"/response-review-v1=true", postmaster, "", 0)
	completeFingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, before+"/response-review-v1=false", postmaster, "", 0)
	approved := deliveryApproval{generation: testDeliveryGeneration, database: reviewFingerprint}
	for _, tc := range []struct {
		name                  string
		leased, pending       bool
		approval              deliveryApproval
		review                string
		deny, oldSession      bool
		pause, lostCommit     bool
		wantState, wantReview string
		checks, scans, writes int
		wantError             bool
	}{
		{name: "invalid flag type", leased: true, review: `"true"`, wantError: true},
		{name: "null flag", leased: true, review: "null", wantError: true},
		{name: "active mail before approval", leased: true, review: "true", wantState: "leased", wantReview: "true"},
		{name: "approval predates cleanup migration", pending: true, review: "true",
			approval: deliveryApproval{generation: testDeliveryGeneration, database: previousFingerprint}, wantState: "pending", wantReview: "true"},
		{name: "active mail and fresh approval", leased: true, review: "true", approval: approved,
			wantState: "leased", wantReview: "false", checks: 1, scans: 1, writes: 1},
		{name: "activate mail and cleanup together", pending: true, review: "true", approval: approved,
			wantState: "leased", wantReview: "false", checks: 1, scans: 1, writes: 1},
		{name: "owner reopens only delivery after pause", pending: true, review: "false",
			approval:  deliveryApproval{generation: testDeliveryGeneration, database: completeFingerprint},
			wantState: "leased", wantReview: "false", checks: 1, writes: 1},
		{name: "stale row after restore", leased: true, review: "true",
			approval:  deliveryApproval{generation: testDeliveryGeneration, database: deliveryDatabaseFingerprint(database, databaseOID, tableOID+1, before+"/response-review-v1=true", postmaster, "", 0)},
			wantState: "leased", wantReview: "true"},
		{name: "Kubernetes refuses the previous approval", leased: true, review: "true", approval: approved, deny: true,
			wantState: "leased", wantReview: "true", checks: 1},
		{name: "old session closes before retry", leased: true, review: "true", approval: approved, oldSession: true,
			wantState: "leased", wantReview: "false", checks: 2, scans: 2, writes: 1},
		{name: "manual pause suppresses the cleanup approval", review: "true", approval: approved,
			wantState: "paused", wantReview: "true"},
		{name: "owner pauses after verification", leased: true, review: "true", approval: approved, pause: true,
			wantState: "paused", wantReview: "true", checks: 1, scans: 1, writes: 1},
		{name: "retry observes the committed cleanup without applying it twice", leased: true, review: "true", approval: approved, lostCommit: true,
			wantState: "leased", wantReview: "false", checks: 1, scans: 1, writes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "delivery-protocol-v1")
			for _, name := range []string{marker, filepath.Join(filepath.Dir(marker), responseReviewMarker)} {
				if err := os.WriteFile(name, []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			leased, pending, rowVersion, review := tc.leased, tc.pending, before, tc.review
			checks, scans, writes := 0, 0, 0
			pods := []string{"source-a", "source-b", "initializer"}
			reader := authorityTestReader(func(_ context.Context, query string, args ...any) pgx.Row {
				return authorityTestRow(func(dest ...any) error {
					switch query {
					case locateDeliveryProtocol:
						*dest[0].(*bool), *dest[1].(*bool) = true, true
					case readDeliveryProtocol:
						*dest[0].(*string), *dest[1].(*bool), *dest[2].(*bool) = testDeliveryGeneration, leased, pending
						*dest[3].(*string), *dest[4].(*uint32), *dest[5].(*uint32) = database, databaseOID, tableOID
						*dest[6].(*string), *dest[7].(*time.Time), *dest[10].(*json.RawMessage) = rowVersion, postmaster, json.RawMessage(review)
					case responseReviewSessionsDrained:
						scans++
						want := []string{"kaname-review:source-a", "kaname-review:source-b", "kaname-review:initializer"}
						if args[0] != runtimeRole || !slices.Equal(args[1].([]string), want) {
							t.Fatalf("session census must use the runtime login and approved Pods, got %v", args)
						}
						*dest[0].(*bool) = !tc.oldSession || scans > 1
					case activateResponseReview:
						writes++
						if !slices.Equal(args, []any{testDeliveryGeneration, tableOID, before, tc.leased, tc.pending, tc.review == "true"}) {
							t.Fatalf("response cleanup approval did not bind the complete row: %v", args)
						}
						if tc.pause {
							leased, pending = false, false
							return pgx.ErrNoRows
						}
						*dest[0].(*string), *dest[1].(*bool), *dest[2].(*bool), *dest[3].(*string) = testDeliveryGeneration, true, false, after
					default:
						t.Fatalf("unexpected query: %s", query)
					}
					return nil
				})
			})
			verify := func(_ context.Context, approval deliveryApproval) ([]string, error) {
				checks++
				expected := tc.approval
				expected.reviewPending = tc.review == "true"
				if approval != expected {
					t.Fatalf("unexpected approval %#v", approval)
				}
				if tc.deny {
					return nil, nil
				}
				return pods, nil
			}
			session := deliveryTestSession{authorityTestReader: reader, tx: &deliveryTestTransaction{
				authorityTestReader: reader,
				exec: func(query string) error {
					if checks == 0 || query != lockDeliveryProtocol {
						t.Fatalf("unexpected lock before the fresh Kubernetes decision: %s", query)
					}
					return nil
				},
				commit: func() error {
					leased, pending, rowVersion, review = true, false, after, "false"
					if tc.lostCommit {
						return io.ErrUnexpectedEOF
					}
					return nil
				},
			}}
			got, err := deliveryProtocolResult(t.Context(), session, marker, runtimeRole, tc.approval, verify)
			if tc.oldSession || tc.lostCommit {
				if err == nil || (tc.oldSession && (!errors.Is(err, errResponseReviewSessions) || !leased || pending || review != "true" || writes != 0)) {
					t.Fatalf("unknown outcome or old session cannot authorize cleanup: evidence=%+v error=%v", got, err)
				}
				got, err = deliveryProtocolResult(t.Context(), session, marker, runtimeRole, tc.approval, verify)
			}
			if checks != tc.checks || scans != tc.scans || writes != tc.writes {
				t.Fatalf("checks=%d scans=%d writes=%d, want %d %d %d", checks, scans, writes, tc.checks, tc.scans, tc.writes)
			}
			if tc.wantError {
				if err == nil {
					t.Fatal("unexpected success")
				}
				return
			}
			wantFingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, rowVersion+"/response-review-v1="+tc.wantReview, postmaster, "", 0)
			if err != nil || got.State != tc.wantState || got.ResponseReviewPending == nil ||
				*got.ResponseReviewPending != (tc.wantReview == "true") || got.Generation != testDeliveryGeneration || got.Database != wantFingerprint {
				t.Fatalf("unexpected protocol evidence %+v, error=%v", got, err)
			}
		})
	}
}

func TestResponseReviewRuntimeSessionIdentifiesThePod(t *testing.T) {
	marker := filepath.Join(t.TempDir(), responseReviewMarker)
	const dsn = "postgres://runtime:secret@database/kaname?sslmode=verify-full&application_name=old"
	got, err := responseReviewRuntimeDSN(dsn, testDeliveryGeneration, marker)
	if err != nil || got != dsn {
		t.Fatal("a previous image must keep its ordinary session identity")
	}
	if err := os.WriteFile(marker, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = responseReviewRuntimeDSN(dsn, "", marker)
	if err != nil || got != dsn {
		t.Fatal("a launch without a Pod UID must not claim a managed session")
	}
	got, err = responseReviewRuntimeDSN(dsn, testDeliveryGeneration, marker)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(got)
	if err != nil || parsed.Query().Get("application_name") != responseReviewApplicationPrefix+testDeliveryGeneration ||
		parsed.Query().Get("sslmode") != "verify-full" || parsed.User.Username() != "runtime" {
		t.Fatal("the database URL must identify the exact capable Pod while preserving connection settings")
	}
}
