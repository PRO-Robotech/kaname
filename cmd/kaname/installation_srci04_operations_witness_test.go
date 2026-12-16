// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const (
	srci04RefusalCaseID      = "IAM-ROL-GET-SRCI04-OLD-ID-REFUSED"
	srci04RefusalLeaf        = "srci04-grant-old-admin"
	srci04RefusalRequestName = srci04RefusalCaseID + " :: " + srci04RefusalLeaf
	srci04RefusalAssertions  = 5
	// This pins the reviewed one-leaf collection with all five checks.
	srci04RefusalCollectionSHA256 = "6bdc1ec88fcfe92771b42d534685889c6fc05a32934785131db50b4388c42512"
)

var (
	srci04RunIDPattern  = regexp.MustCompile(`^[A-Za-z0-9-]{16,80}$`)
	srci04SHA256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type srci04OperationsWitness struct {
	child  *rid02OwnedChild
	pool   *pgxpool.Pool
	input  ridNewmanToolInput
	before int64
}

type srci04OperationsReceipt struct {
	RunID               string `json:"runId"`
	CaseID              string `json:"caseId"`
	Leaf                string `json:"leaf"`
	OperationsBefore    int64  `json:"operationsBefore"`
	OperationsAfter     int64  `json:"operationsAfter"`
	NewmanReceiptSHA256 string `json:"newmanReceiptSHA256"`
}

// The dedicated SRCI-04 proof route calls this after verified post-ACK ownership,
// immediately before releasing the existing owned Node permit.
func srci04ObserveBeforePermit(t *testing.T, ctx context.Context, child *rid02OwnedChild, input ridNewmanToolInput) srci04OperationsWitness {
	t.Helper()
	require.True(t, srci04ValidWitnessInput(input), "exact SRCI-04 refusal identity required")
	require.True(t, child != nil && child.world != nil && child.world.given != nil &&
		child.world.given.pool != nil && child.dir == input.Evidence, "owned isolated SRCI-04 fixture required")

	pool := child.world.given.pool
	before, err := srci04ReadOperationsCount(ctx, pool)
	require.True(t, err == nil, "SRCI-04 pre-permit operations census failed")
	return srci04OperationsWitness{child: child, pool: pool, input: input, before: before}
}

// The dedicated route calls this immediately after verifying newman-finished,
// reaping the owned child, and completing the existing parent audit. The caller
// can publish the returned receipt after this method succeeds.
func (w srci04OperationsWitness) afterVerifiedReap(t *testing.T, ctx context.Context, audit *ridNewmanAuditResult) srci04OperationsReceipt {
	t.Helper()
	require.True(t, w.child != nil && w.pool != nil, "SRCI-04 pre-permit census required")
	select {
	case <-w.child.exited:
	default:
		t.Fatal("SRCI-04 owned child has not been reaped")
	}
	require.True(t, w.child.seenEvent && w.child.waitErr == nil && !t.Failed(), "verified SRCI-04 terminal required")
	requireSRCI04CleanParentAudit(t, audit)

	after, err := srci04ReadOperationsCount(ctx, w.pool)
	require.True(t, err == nil, "SRCI-04 post-reap operations census failed")
	raw, err := os.ReadFile(filepath.Join(w.child.dir, "newman", "stdout"))
	require.True(t, err == nil, "owned SRCI-04 Newman receipt unavailable")
	proof, err := srci04BindOperationsReceipt(w.input, w.before, after, raw)
	require.NoError(t, err)
	return proof
}

func requireSRCI04CleanParentAudit(t *testing.T, audit *ridNewmanAuditResult) {
	t.Helper()
	require.False(t, t.Failed(), "verified SRCI-04 owned process terminal required")
	require.True(t, audit != nil && len(audit.Errors) == 0, "verified SRCI-04 parent audit required")
	for _, check := range []string{"allFourStreams", "actualFD5Secrets", "nodeIdentity", "preStdinIdentity", "postACKIdentity", "nodeAbsent", "groupAbsent", "toolTree", "allToolIdentityReads"} {
		require.True(t, audit.Checks[check], "SRCI-04 parent audit check failed: %s", check)
	}

}

func srci04ReadOperationsCount(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(closeCtx)
	}()

	var count int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM kaname.operations`).Scan(&count); err != nil {
		return 0, err
	}
	return count, tx.Commit(ctx)
}

func srci04ValidWitnessInput(in ridNewmanToolInput) bool {
	return in.CaseID == srci04RefusalCaseID && in.CollectionSHA == srci04RefusalCollectionSHA256 &&
		srci04ValidPublicToolIdentities(in)
}

func srci04ValidPublicToolIdentities(in ridNewmanToolInput) bool {
	if in.Probe != "" || !srci04RunIDPattern.MatchString(in.RunID) {
		return false
	}
	for _, digest := range []string{in.PackageSHA, in.NodeSHA, in.ScriptSHA, in.TreeSHA, in.TestExecutableSHA} {
		if !srci04SHA256Pattern.MatchString(digest) {
			return false
		}
	}
	return true
}

func srci04BindOperationsReceipt(in ridNewmanToolInput, before, after int64, raw []byte) (srci04OperationsReceipt, error) {
	if before < 0 || before != after {
		return srci04OperationsReceipt{}, errors.New("SRCI-04 operations count differs across the refusal")
	}
	var report struct {
		ridNewmanReceipt
		Run struct {
			Executions []struct {
				Item                 struct{ Name string }
				Request              struct{ Method string }
				Response             struct{ Code int }
				RequestError         json.RawMessage
				ActualExpectedOrigin bool
				Assertions           []struct {
					Assertion string
					Skipped   *bool
					Error     json.RawMessage
				}
			}
		}
	}
	if !srci04ValidWitnessInput(in) || json.Unmarshal(raw, &report) != nil ||
		!report.OK || report.SchemaVersion != 1 || report.NewmanVersion != "6.2.2" ||
		report.CaseID != in.CaseID || report.Producer.RunID != in.RunID ||
		report.Producer.TestExecutableSHA != in.TestExecutableSHA || report.CollectionSHA != in.CollectionSHA ||
		report.PackageSHA != in.PackageSHA || report.NodeSHA != in.NodeSHA ||
		report.RunnerSHA != in.ScriptSHA || report.TreeSHA != in.TreeSHA {
		return srci04OperationsReceipt{}, errors.New("SRCI-04 Newman receipt identity mismatch")
	}

	counts := report.Counts
	if counts.DeclaredRequests != 1 || counts.UniqueRequests != 1 || counts.Requests != 1 ||
		len(report.Run.Executions) != 1 || counts.Assertions != srci04RefusalAssertions ||
		counts.Failed != 0 || counts.Skipped != 0 || counts.Unanswered != 0 || counts.FailureCount != 0 ||
		counts.WrongOrigin != 0 || counts.UnexpectedItems != 0 || counts.EmptyAssertionRequests != 0 || len(counts.Missing) != 0 {
		return srci04OperationsReceipt{}, errors.New("SRCI-04 requires one execution and all five refusal assertions")
	}

	execution := report.Run.Executions[0]
	if execution.Item.Name != srci04RefusalRequestName || execution.Request.Method != http.MethodPost ||
		execution.Response.Code != http.StatusForbidden || !execution.ActualExpectedOrigin ||
		len(execution.RequestError) != 0 || len(execution.Assertions) != srci04RefusalAssertions {
		return srci04OperationsReceipt{}, errors.New("SRCI-04 requires the exact completed 403 POST")
	}
	for i, assertion := range execution.Assertions {
		if assertion.Assertion != "assertion-"+strconv.Itoa(i) || assertion.Skipped == nil ||
			*assertion.Skipped || len(assertion.Error) != 0 {
			return srci04OperationsReceipt{}, errors.New("SRCI-04 refusal assertion evidence is incomplete")
		}
	}

	digest := sha256.Sum256(raw)
	return srci04OperationsReceipt{
		RunID: in.RunID, CaseID: srci04RefusalCaseID, Leaf: srci04RefusalLeaf,
		OperationsBefore: before, OperationsAfter: after, NewmanReceiptSHA256: hex.EncodeToString(digest[:]),
	}, nil
}
