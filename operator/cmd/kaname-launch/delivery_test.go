// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const testDeliveryGeneration = "251901bc-e3a6-4ae6-b9db-92987205e61f"

type deliveryTestSession struct {
	authorityTestReader
	tx *deliveryTestTransaction
}

func (s deliveryTestSession) Begin(context.Context) (pgx.Tx, error) { return s.tx, nil }

type deliveryTestTransaction struct {
	pgx.Tx
	authorityTestReader
	exec   func(string) error
	commit func() error
}

func (tx *deliveryTestTransaction) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	return tx.authorityTestReader.QueryRow(ctx, query, args...)
}
func (tx *deliveryTestTransaction) Exec(_ context.Context, query string, _ ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, tx.exec(query)
}
func (tx *deliveryTestTransaction) Commit(context.Context) error   { return tx.commit() }
func (tx *deliveryTestTransaction) Rollback(context.Context) error { return nil }

func TestDeliveryProtocolInitialization(t *testing.T) {
	const (
		database                = "kaname"
		databaseOID      uint32 = 100
		tableOID         uint32 = 101
		rowVersion              = "113"
		activatedVersion        = "114"
		host                    = "192.0.2.1"
		port             int32  = 5432
	)
	postmaster := time.UnixMicro(200)
	fingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, rowVersion, postmaster, host, port)
	for _, tc := range []struct {
		name, marker, approve, want, wantErr string
		exists, leased, pending, changed     bool
		uncertain                            string
		approvalDatabase                     string
		verifyError                          error
		denied, tableBusy                    bool
		checks, writes                       int
	}{
		{name: "legacy database", want: "legacy"},
		{name: "old image on the upgraded database", exists: true, wantErr: "does not support"},
		{name: "wrong marker", exists: true, marker: "2\n", wantErr: "does not support"},
		{name: "fresh or restored active database", exists: true, marker: "1\n", leased: true, want: "leased"},
		{name: "legacy upgrade without approval", exists: true, marker: "1\n", pending: true, want: "pending"},
		{name: "stale generation", exists: true, marker: "1\n", pending: true, approve: "bbcd6bbd-c3eb-4ec7-bf20-0d21496a22f6", approvalDatabase: fingerprint, want: "pending"},
		{name: "approval without database binding", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, want: "pending"},
		{name: "same generation on restored relation", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration,
			approvalDatabase: deliveryDatabaseFingerprint(database, databaseOID, tableOID+1, rowVersion, postmaster, host, port), want: "pending"},
		{name: "same generation on replaced row", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration,
			approvalDatabase: deliveryDatabaseFingerprint(database, databaseOID, tableOID, "112", postmaster, host, port), want: "pending"},
		{name: "same generation after postmaster restart", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration,
			approvalDatabase: deliveryDatabaseFingerprint(database, databaseOID, tableOID, rowVersion, postmaster.Add(-time.Second), host, port), want: "pending"},
		{name: "matching approval", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			want: "leased", checks: 1, writes: 1},
		{name: "stale Kubernetes approval", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			denied: true, want: "pending", checks: 1},
		{name: "Kubernetes API unavailable", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			verifyError: errors.New("Kubernetes unavailable"), wantErr: "Kubernetes unavailable", checks: 1},
		{name: "table becomes locked during verification", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			tableBusy: true, wantErr: "SQLSTATE 55P03", checks: 1},
		{name: "already active with approval", exists: true, marker: "1\n", leased: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint, want: "leased"},
		{name: "connection lost before activation commit", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			uncertain: "before", want: "leased", checks: 2, writes: 2},
		{name: "connection lost after activation commit", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint,
			uncertain: "after", want: "leased", checks: 1, writes: 1},
		{name: "maintenance pause with matching approval", exists: true, marker: "1\n", approve: testDeliveryGeneration, approvalDatabase: fingerprint, want: "paused"},
		{name: "owner pauses during activation", exists: true, marker: "1\n", pending: true, approve: testDeliveryGeneration, approvalDatabase: fingerprint, changed: true, want: "paused", checks: 1, writes: 1},
		{name: "invalid flags", exists: true, marker: "1\n", leased: true, pending: true, wantErr: "invalid delivery protocol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "delivery-protocol-v1")
			if tc.marker != "" {
				if err := os.WriteFile(marker, []byte(tc.marker), 0600); err != nil {
					t.Fatal(err)
				}
			}
			leased, pending, writes := tc.leased, tc.pending, 0
			version := rowVersion
			reader := authorityTestReader(func(_ context.Context, query string, args ...any) pgx.Row {
				return authorityTestRow(func(destinations ...any) error {
					switch query {
					case locateDeliveryProtocol:
						*destinations[0].(*bool) = tc.exists
						return nil
					case activateDeliveryProtocol:
						writes++
						if !slices.Equal(args, []any{testDeliveryGeneration, tableOID, rowVersion}) {
							t.Fatal("approval must bind the observed generation, relation and row version")
						}
						if tc.changed {
							pending = false
							return pgx.ErrNoRows
						}
						*destinations[0].(*string) = testDeliveryGeneration
						*destinations[1].(*bool), *destinations[2].(*bool) = true, false
						*destinations[3].(*string) = activatedVersion
						return nil
					case readDeliveryProtocol:
						*destinations[3].(*string), *destinations[4].(*uint32), *destinations[5].(*uint32) = database, databaseOID, tableOID
						*destinations[6].(*string), *destinations[7].(*time.Time) = version, postmaster
						*destinations[8].(*string), *destinations[9].(*int32) = host, port
					default:
						t.Fatalf("unexpected delivery query: %s", query)
					}
					*destinations[0].(*string) = testDeliveryGeneration
					*destinations[1].(*bool), *destinations[2].(*bool) = leased, pending
					return nil
				})
			})
			approval := deliveryApproval{generation: tc.approve, database: tc.approvalDatabase}
			checks := 0
			verify := func(_ context.Context, bound deliveryApproval) ([]string, error) {
				if bound != approval {
					t.Fatalf("activation checked a mismatched approval: %+v", bound)
				}
				checks++
				if tc.denied {
					return nil, nil
				}
				return []string{"pod"}, tc.verifyError
			}
			session := deliveryTestSession{authorityTestReader: reader, tx: &deliveryTestTransaction{
				authorityTestReader: reader,
				exec: func(query string) error {
					if query != lockDeliveryProtocol || checks == 0 {
						t.Fatal("the activation transaction must lock the table without waiting after Kubernetes verification")
					}
					if tc.tableBusy {
						return &pgconn.PgError{Code: "55P03"}
					}
					return nil
				},
				commit: func() error {
					if tc.uncertain == "before" && writes == 1 {
						return io.ErrUnexpectedEOF
					}
					leased, pending, version = true, false, activatedVersion
					if tc.uncertain == "after" && writes == 1 {
						return io.ErrUnexpectedEOF
					}
					return nil
				},
			}}
			got, err := deliveryProtocolResult(t.Context(), session, marker, "runtime", approval, verify)
			if tc.uncertain != "" {
				if err == nil || !strings.Contains(err.Error(), "could not activate") || (got != deliveryProtocolEvidence{}) {
					t.Fatalf("a lost activation result cannot authorize readiness: delivery=%+v, error=%v", got, err)
				}
				got, err = deliveryProtocolResult(t.Context(), session, marker, "runtime", approval, verify)
			}
			if checks != tc.checks {
				t.Fatalf("performed %d Kubernetes checks, want %d", checks, tc.checks)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || writes != 0 {
					t.Fatalf("expected safe failure, got %v, writes %d", err, writes)
				}
				return
			}
			if err != nil || got.State != tc.want || writes != tc.writes {
				t.Fatalf("delivery=%+v, writes=%d, error=%v", got, writes, err)
			}
			if tc.exists && (got.Generation != testDeliveryGeneration ||
				got.Database != deliveryDatabaseFingerprint(database, databaseOID, tableOID, version, postmaster, host, port)) {
				t.Fatal("initialization did not report the observed database identity and generation")
			}
		})
	}
}

func TestDeliveryChecksImageBeforeAndAfterMigrations(t *testing.T) {
	for _, tc := range []struct {
		name, marker                               string
		initial, wantError                         bool
		initialReview, migrateReview, reviewMarker bool
		wantChecks, wantRuns                       int
	}{
		{name: "existing protocol rejects an old image before migrations", initial: true, wantError: true, wantChecks: 1},
		{name: "protocol introduced by migrations still requires a capable image", wantError: true, wantChecks: 2, wantRuns: 1},
		{name: "capable image can upgrade the old schema", marker: "1\n", wantChecks: 2, wantRuns: 1},
		{name: "delivery v1 image cannot run migrations with response cleanup already installed",
			initial: true, initialReview: true, marker: "1\n", wantError: true, wantChecks: 1},
		{name: "response cleanup migration requires the new image marker",
			initial: true, migrateReview: true, marker: "1\n", wantError: true, wantChecks: 2, wantRuns: 1},
		{name: "new image can migrate from delivery v1",
			initial: true, migrateReview: true, marker: "1\n", reviewMarker: true, wantChecks: 2, wantRuns: 1},
		{name: "new image can migrate from pre-protocol",
			migrateReview: true, marker: "1\n", reviewMarker: true, wantChecks: 2, wantRuns: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "delivery-protocol-v1")
			if tc.marker != "" {
				if err := os.WriteFile(marker, []byte(tc.marker), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.reviewMarker {
				if err := os.WriteFile(filepath.Join(filepath.Dir(marker), responseReviewMarker), []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			installed, review, checks, runs := tc.initial, tc.initialReview, 0, 0
			db := authorityTestReader(func(_ context.Context, _ string, _ ...any) pgx.Row {
				return authorityTestRow(func(destinations ...any) error {
					*destinations[0].(*bool), *destinations[1].(*bool) = installed, review
					return nil
				})
			})
			err := migrateWithDeliveryPreflight(func() error {
				checks++
				_, err := checkDeliveryProtocolImage(t.Context(), db, marker)
				return err
			}, func() error {
				runs++
				installed, review = true, tc.migrateReview
				return nil
			})
			if (err != nil) != tc.wantError || checks != tc.wantChecks || runs != tc.wantRuns {
				t.Fatalf("checks=%d migrations=%d error=%v", checks, runs, err)
			}
		})
	}
}
