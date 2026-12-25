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
	expected := []string{"evt-1", "evt-2", "evt-3"}
	rows := []pgSIEMRow{
		{EventID: "evt-1", Status: "sent", HasSentAt: true},
		{EventID: "evt-2", Status: "sent", HasSentAt: true},
		{EventID: "evt-3", Status: "sent", HasSentAt: true},
	}

	sum, err := evaluateSIEMOutboxSnapshot(expected, rows)
	if err != nil {
		t.Fatalf("expected PASS, got error: %v", err)
	}
	if sum.OutboxTotal != 3 || sum.Sent != 3 || sum.Pending != 0 || sum.InvalidReceiptErrors != 0 || sum.VerifiedExpectedIDs != 3 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestEvaluateSIEMOutboxSnapshot_MalformedReceiptFails(t *testing.T) {
	expected := []string{"evt-1", "evt-2"}
	rows := []pgSIEMRow{
		{EventID: "evt-1", Status: "pending", HasSentAt: false, LastError: "invalid_receipt_timestamp"},
		{EventID: "evt-2", Status: "pending", HasSentAt: false, LastError: "invalid_receipt_timestamp"},
	}

	sum, err := evaluateSIEMOutboxSnapshot(expected, rows)
	if err == nil {
		t.Fatalf("expected failure on invalid_receipt_timestamp, got PASS (summary=%+v)", sum)
	}
	if !strings.Contains(err.Error(), "invalid_receipt_timestamp") {
		t.Fatalf("expected error mentioning invalid_receipt_timestamp, got %v", err)
	}
	if sum.Sent != 0 || sum.Pending != 2 || sum.InvalidReceiptErrors != 2 {
		t.Fatalf("unexpected summary on invalid receipts: %+v", sum)
	}
}

func TestEvaluateSIEMOutboxSnapshot_PartialPendingOrMissingEventIDFails(t *testing.T) {
	t.Run("partial pending row", func(t *testing.T) {
		expected := []string{"evt-1", "evt-2"}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true},
			{EventID: "evt-2", Status: "pending", HasSentAt: false},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when 1 row is still pending")
		}
	})

	t.Run("missing sink delivery row", func(t *testing.T) {
		expected := []string{"evt-1", "evt-2"}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true},
			{EventID: "evt-2", Status: "missing", HasSentAt: false},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when 1 outbox row has no sink delivery row")
		}
	})

	t.Run("missing sent_at timestamp", func(t *testing.T) {
		expected := []string{"evt-1"}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: false},
		}
		if _, err := evaluateSIEMOutboxSnapshot(expected, rows); err == nil {
			t.Fatal("expected failure when sent_at is NULL")
		}
	})

	t.Run("expected event_id absent from PostgreSQL", func(t *testing.T) {
		expected := []string{"evt-1", "evt-ghost"}
		rows := []pgSIEMRow{
			{EventID: "evt-1", Status: "sent", HasSentAt: true},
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

func TestWaitForRoleFlipConvergence_RevokeWaitsForCheckBeforeUpdate(t *testing.T) {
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
			return checkCalls == 1, nil // true on attempt 1, false on attempt 2
		},
		func(context.Context) (probeProjectUpdateResp, error) {
			updateCalls++
			return probeProjectUpdateResp{HTTPStatus: http.StatusForbidden, ActiveJTI: jti}, nil
		},
	)
	if err != nil {
		t.Fatalf("expected revoke convergence, got error: %v", err)
	}
	if res.Attempts != 2 || updateCalls != 1 || res.CheckAllowed || res.UpdateResp.HTTPStatus != http.StatusForbidden {
		t.Fatalf("unexpected revoke convergence result: res=%+v updateCalls=%d", res, updateCalls)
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
