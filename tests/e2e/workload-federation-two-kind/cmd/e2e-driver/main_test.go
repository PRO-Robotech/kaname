// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEvaluateSIEMOutboxSnapshot_AllSentZeroPendingPasses(t *testing.T) {
	expected := []expectedSIEMEvent{
		{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "kaname-iam-audit-v1", ChecksumSHA256: strings.Repeat("a", 64)},
		{EventID: "evt-2", ReceiptID: "rcpt-2", Stream: "kaname-iam-audit-v1", ChecksumSHA256: strings.Repeat("b", 64)},
		{EventID: "evt-3", ReceiptID: "rcpt-3", Stream: "kaname-iam-audit-v1", ChecksumSHA256: strings.Repeat("c", 64)},
	}
	rows := []pgSIEMRow{
		{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-1", ReceiptStream: "kaname-iam-audit-v1", ReceiptChecksum: strings.Repeat("a", 64)},
		{EventID: "evt-2", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-2", ReceiptStream: "kaname-iam-audit-v1", ReceiptChecksum: strings.Repeat("b", 64)},
		{EventID: "evt-3", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-3", ReceiptStream: "kaname-iam-audit-v1", ReceiptChecksum: strings.Repeat("c", 64)},
	}

	sum, err := evaluateSIEMOutboxSnapshot(expected, rows)
	if err != nil {
		t.Fatalf("expected PASS, got error: %v", err)
	}
	if sum.OutboxTotal != 3 || sum.Sent != 3 || sum.Pending != 0 || sum.InvalidReceiptErrors != 0 || sum.VerifiedExpectedIDs != 3 || sum.VerifiedReceipts != 3 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestEvaluateSIEMOutboxSnapshot_MalformedReceiptFails(t *testing.T) {
	expected := []expectedSIEMEvent{
		{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "kaname-iam-audit-v1", ChecksumSHA256: strings.Repeat("a", 64)},
		{EventID: "evt-2", ReceiptID: "rcpt-2", Stream: "kaname-iam-audit-v1", ChecksumSHA256: strings.Repeat("b", 64)},
	}
	rows := []pgSIEMRow{
		{EventID: "evt-1", Status: "pending", HasSentAt: false, LastError: "invalid_receipt_timestamp"},
		{EventID: "evt-2", Status: "pending", HasSentAt: false, LastError: "invalid_receipt_timestamp"},
	}

	sum, err := evaluateSIEMOutboxSnapshot(expected, rows)
	if err == nil {
		t.Fatalf("expected failure on invalid_receipt_timestamp, got PASS (summary=%+v)", sum)
	}
	if !strings.Contains(err.Error(), "invalid_receipt") {
		t.Fatalf("expected error mentioning invalid_receipt, got %v", err)
	}
	if sum.Sent != 0 || sum.Pending != 2 || sum.InvalidReceiptErrors != 2 {
		t.Fatalf("unexpected summary on invalid receipts: %+v", sum)
	}
}

func TestEvaluateSIEMOutboxSnapshot_PartialPendingOrMissingEventIDFails(t *testing.T) {
	validSum := strings.Repeat("a", 64)
	t.Run("partial pending row", func(t *testing.T) {
		expected := []expectedSIEMEvent{{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum}, {EventID: "evt-2"}}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-1", ReceiptStream: "s", ReceiptChecksum: validSum},
			{EventID: "evt-2", Status: "pending", HasSentAt: false},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when 1 row is still pending")
		}
	})

	t.Run("missing sink delivery row", func(t *testing.T) {
		expected := []expectedSIEMEvent{{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum}, {EventID: "evt-2"}}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-1", ReceiptStream: "s", ReceiptChecksum: validSum},
			{EventID: "evt-2", Status: "missing", HasSentAt: false},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when 1 outbox row has no sink delivery row")
		}
	})

	t.Run("missing durable receipt_id or receipt_checksum", func(t *testing.T) {
		expected := []expectedSIEMEvent{{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum}}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "", ReceiptStream: "s", ReceiptChecksum: validSum},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when receipt_id is empty")
		}
	})

	t.Run("checksum mismatch between PG and sink", func(t *testing.T) {
		expected := []expectedSIEMEvent{{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum}}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-1", ReceiptStream: "s", ReceiptChecksum: strings.Repeat("f", 64)},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure on checksum mismatch")
		}
	})

	t.Run("missing sent_at timestamp", func(t *testing.T) {
		expected := []expectedSIEMEvent{{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum}}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: false, ReceiptID: "rcpt-1", ReceiptStream: "s", ReceiptChecksum: validSum},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when sent_at is NULL")
		}
	})

	t.Run("expected event_id absent from PostgreSQL", func(t *testing.T) {
		expected := []expectedSIEMEvent{
			{EventID: "evt-1", ReceiptID: "rcpt-1", Stream: "s", ChecksumSHA256: validSum},
			{EventID: "evt-ghost", ReceiptID: "rcpt-2", Stream: "s", ChecksumSHA256: validSum},
		}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true, ReceiptID: "rcpt-1", ReceiptStream: "s", ReceiptChecksum: validSum},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when expected event_id is missing from PostgreSQL")
		}
	})
}

func TestWaitForRoleFlipConvergence_AsyncGrantConvergesOnSameJTI(t *testing.T) {
	const jti = "tok-same-jti-1"
	var calls int
	res, err := waitForRoleFlipConvergence(
		context.Background(),
		2*time.Second,
		5*time.Millisecond,
		true,
		jti,
		func(context.Context) (bool, error) {
			calls++
			// First two attempts race with async ReconcileBindingForward.
			return calls >= 3, nil
		},
		func(context.Context) (probeProjectUpdateResp, error) {
			if calls < 3 {
				return probeProjectUpdateResp{HTTPStatus: http.StatusForbidden, ActiveJTI: jti, ErrorMsg: "permission denied"}, nil
			}
			return probeProjectUpdateResp{HTTPStatus: http.StatusOK, OperationDone: true, OperationError: 0, ActiveJTI: jti}, nil
		},
	)
	if err != nil {
		t.Fatalf("expected convergence, got error: %v", err)
	}
	if res.Attempts != 3 || len(res.Observations) != 3 || !res.CheckAllowed || res.UpdateResp.HTTPStatus != http.StatusOK || res.UpdateResp.ActiveJTI != jti {
		t.Fatalf("unexpected convergence result: %+v", res)
	}
	if res.Observations[0].HTTPStatus != http.StatusForbidden || res.Observations[1].HTTPStatus != http.StatusForbidden || res.Observations[2].HTTPStatus != http.StatusOK {
		t.Fatalf("expected intermediate 403 observations before 200, got %+v", res.Observations)
	}
}

func TestWaitForRoleFlipConvergence_RevokeProbesDirectUpdateIndependentlyAndRequiresSustainedDeny(t *testing.T) {
	const jti = "tok-same-jti-2"
	var checkCalls, updateCalls int
	res, err := waitForRoleFlipConvergence(
		context.Background(),
		2*time.Second,
		5*time.Millisecond,
		false,
		jti,
		func(context.Context) (bool, error) {
			checkCalls++
			// Check denies starting at attempt 2.
			return checkCalls == 1, nil
		},
		func(context.Context) (probeProjectUpdateResp, error) {
			updateCalls++
			// Direct ProjectService.Update lags behind Check on attempt 2 (still 200),
			// then returns sustained 403 on attempts 3 and 4.
			if updateCalls <= 2 {
				return probeProjectUpdateResp{HTTPStatus: http.StatusOK, OperationDone: true, ActiveJTI: jti}, nil
			}
			return probeProjectUpdateResp{HTTPStatus: http.StatusForbidden, ActiveJTI: jti}, nil
		},
	)
	if err != nil {
		t.Fatalf("expected revoke convergence, got error: %v", err)
	}
	if res.Attempts != 4 || checkCalls != 4 || updateCalls != 4 || res.CheckAllowed || res.UpdateResp.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected independent probing on every attempt + 2 consecutive sustained denials, got res=%+v checkCalls=%d updateCalls=%d", res, checkCalls, updateCalls)
	}
	if !res.Observations[0].UpdateCalled || res.Observations[0].HTTPStatus != http.StatusOK || res.Observations[1].HTTPStatus != http.StatusOK {
		t.Fatalf("expected direct Update probed independently even while Check was true/flipping, got %+v", res.Observations)
	}
	if res.Observations[2].HTTPStatus != http.StatusForbidden || res.Observations[3].HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected sustained 403 on attempts 3 and 4, got %+v", res.Observations)
	}
}

func TestWaitForRoleFlipConvergence_RejectsJTIChangeAndTimeout(t *testing.T) {
	t.Run("rejects JTI change", func(t *testing.T) {
		_, err := waitForRoleFlipConvergence(
			context.Background(),
			time.Second,
			5*time.Millisecond,
			true,
			"tok-original",
			func(context.Context) (bool, error) { return true, nil },
			func(context.Context) (probeProjectUpdateResp, error) {
				return probeProjectUpdateResp{HTTPStatus: http.StatusOK, OperationDone: true, ActiveJTI: "tok-different"}, nil
			},
		)
		if err == nil || !strings.Contains(err.Error(), "JTI changed") {
			t.Fatalf("expected JTI change error, got %v", err)
		}
	})

	t.Run("fails explicitly on timeout", func(t *testing.T) {
		_, err := waitForRoleFlipConvergence(
			context.Background(),
			30*time.Millisecond,
			5*time.Millisecond,
			true,
			"tok-same",
			func(context.Context) (bool, error) { return false, nil },
			func(context.Context) (probeProjectUpdateResp, error) {
				return probeProjectUpdateResp{HTTPStatus: http.StatusForbidden, ActiveJTI: "tok-same"}, nil
			},
		)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("expected timeout error, got %v", err)
		}
	})
}

func TestRoleFlipRejectsLateSuccess(t *testing.T) {
	for _, grant := range []bool{true, false} {
		calls := 0
		_, err := waitForRoleFlipConvergence(context.Background(), 20*time.Millisecond, time.Millisecond, grant, "same",
			func(context.Context) (bool, error) { return grant, nil },
			func(context.Context) (probeProjectUpdateResp, error) {
				calls++
				if grant || calls == 2 {
					time.Sleep(25 * time.Millisecond)
				}
				status := http.StatusForbidden
				if grant {
					status = http.StatusOK
				}
				return probeProjectUpdateResp{ActiveJTI: "same", HTTPStatus: status, OperationDone: true}, nil
			})
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("grant=%v: late success accepted (%v)", grant, err)
		}
	}
}

func TestCreateResultRequiresTypedProvider(t *testing.T) {
	const good = `{"@type":"type.googleapis.com/kaname.cloud.iam.v1.IdentityProvider","id":"p","accountId":"a","purpose":"WORKLOAD","name":"n","etag":"e","workload":{"issuer":"issuer","assertionAudience":"aud","policies":[{"version":"1","digest":"d"}]}}`
	if _, err := getCreatedProvider([]byte(good), "a", "n", "issuer"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"@type":"type.googleapis.com/google.protobuf.Empty"}`,
		strings.Replace(good, "v1.IdentityProvider", "v1.Account", 1),
		strings.Replace(good, "WORKLOAD", "HUMAN_LOGIN", 1),
		strings.Replace(good, `"accountId":"a"`, `"accountId":"b"`, 1),
		strings.Replace(good, `"digest":"d"`, `"digest":""`, 1),
	} {
		if _, err := getCreatedProvider([]byte(bad), "a", "n", "issuer"); err == nil {
			t.Fatalf("invalid result accepted: %s", bad)
		}
	}
}
