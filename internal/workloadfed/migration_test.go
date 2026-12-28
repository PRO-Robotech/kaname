// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"testing"
	"time"
)

func TestPlanInlineMigration_CanonicalSpecExampleAndNoAutoMerge(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	future := now.Add(30 * 24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	// Mirrors exact example in 08-migration-acceptance.md § "Пример решения о переводе":
	// 1 active INLINE key bundling 3 subjects with distinct key thumbprints (2 trust roots
	// on the same issuer + 1 second issuer) on an SA with 4 of 24 slots used.
	creds := []InlineCredentialRecord{
		{
			CredentialID: "cred_inline_legacy",
			AccountID:    "acc_pilot",
			SvaID:        "sva_orders",
			ExpiresAt:    &future,
			Entries: []InlineTrustEntry{
				{
					Issuer:                    "https://k8s.cluster-a.local",
					Subject:                   "system:serviceaccount:orders:api",
					Algorithm:                 "RS256",
					PublicKeyThumbprintSHA256: "thumb_root_a",
					TrustRootLabel:            "cluster-a-root-1",
				},
				{
					Issuer:                    "https://k8s.cluster-a.local",
					Subject:                   "system:serviceaccount:orders:worker",
					Algorithm:                 "RS256",
					PublicKeyThumbprintSHA256: "thumb_root_b",
					TrustRootLabel:            "cluster-a-root-2",
				},
				{
					Issuer:                    "https://token.actions.githubusercontent.com",
					Subject:                   "repo:pro-robotech/orders:ref:refs/heads/main",
					Algorithm:                 "RS256",
					PublicKeyThumbprintSHA256: "thumb_github",
					TrustRootLabel:            "github-actions",
				},
			},
		},
		{
			CredentialID: "cred_inline_expired",
			AccountID:    "acc_pilot",
			SvaID:        "sva_orders",
			ExpiresAt:    &past,
			Entries: []InlineTrustEntry{
				{
					Issuer:                    "https://old.example",
					Subject:                   "old-job",
					Algorithm:                 "RS256",
					PublicKeyThumbprintSHA256: "thumb_old",
				},
			},
		},
	}

	plan, err := PlanInlineMigration(now, "acc_pilot", creds, map[string]SAQuotaState{
		"sva_orders": {
			AccountID:              "acc_pilot",
			SvaID:                  "sva_orders",
			CurrentCredentialCount: 4,
			MaxCredentials:         24,
		},
	})
	if err != nil {
		t.Fatalf("PlanInlineMigration: %v", err)
	}

	if plan.ActiveInlineCount != 1 || plan.ExpiredInlineCount != 1 || plan.TotalActiveSubjects != 3 {
		t.Fatalf("unexpected inventory counts: %+v", plan)
	}

	// Distinct thumbprints under https://k8s.cluster-a.local MUST NOT be auto-merged.
	if len(plan.ProviderCandidates) != 3 {
		t.Fatalf("expected 3 separate provider candidates (no auto-merge across thumbprints), got %d: %+v",
			len(plan.ProviderCandidates), plan.ProviderCandidates)
	}
	if !plan.HasUnapprovedMultiRootIssuer {
		t.Fatal("expected HasUnapprovedMultiRootIssuer=true when same issuer has 2 distinct key thumbprints")
	}
	multiRootFlagged := 0
	for _, c := range plan.ProviderCandidates {
		if c.Issuer == "https://k8s.cluster-a.local" {
			if !c.RequiresExplicitMergeApproval || c.MergeWarning == "" {
				t.Fatalf("expected RequiresExplicitMergeApproval on multi-root candidate %+v", c)
			}
			multiRootFlagged++
		} else if c.RequiresExplicitMergeApproval {
			t.Fatalf("single-root issuer should not require merge approval: %+v", c)
		}
	}
	if multiRootFlagged != 2 {
		t.Fatalf("expected 2 multi-root candidates for cluster-a, got %d", multiRootFlagged)
	}

	// Exact quota arithmetic from 08-migration-acceptance.md: 4 used + 3 new = 7 peak, 6 post-migration.
	if len(plan.QuotaProjections) != 1 {
		t.Fatalf("expected 1 SA quota projection, got %d", len(plan.QuotaProjections))
	}
	qp := plan.QuotaProjections[0]
	if qp.CurrentUsed != 4 || qp.NewProviderRefCount != 3 || qp.PeakUsed != 7 || qp.PostMigrationUsed != 6 || qp.ExceedsPeakQuota {
		t.Fatalf("unexpected quota projection: %+v", qp)
	}
	if plan.HasQuotaBlocker {
		t.Fatal("7 <= 24 must not trigger HasQuotaBlocker")
	}

	// Dual-path revoke warning must flag N=3 bundled sibling impact.
	if len(plan.DualPathRevokeActions) != 1 {
		t.Fatalf("expected 1 dual-path revoke action, got %d", len(plan.DualPathRevokeActions))
	}
	act := plan.DualPathRevokeActions[0]
	if !act.AffectsSiblingSubjects || act.BundledSubjectCount != 3 || act.Warning == "" {
		t.Fatalf("expected bundled sibling warning for 3-subject INLINE key, got %+v", act)
	}
}

func TestPlanInlineMigration_QuotaBlockerAndCrossAccountValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()

	// Cross-account credential mixing rejected.
	_, err := PlanInlineMigration(now, "acc_a", []InlineCredentialRecord{{
		CredentialID: "cred_b",
		AccountID:    "acc_b",
		SvaID:        "sva_1",
		Entries: []InlineTrustEntry{{
			Issuer: "https://iss.example", Subject: "sub1", Algorithm: "ES256", PublicKeyThumbprintSHA256: "t1",
		}},
	}}, nil)
	if err == nil {
		t.Fatal("expected cross-account credential to be rejected")
	}

	// Peak quota overflow flagged.
	plan, err := PlanInlineMigration(now, "acc_a", []InlineCredentialRecord{{
		CredentialID: "cred_a",
		AccountID:    "acc_a",
		SvaID:        "sva_full",
		Entries: []InlineTrustEntry{
			{Issuer: "https://iss.example", Subject: "s1", Algorithm: "ES256", PublicKeyThumbprintSHA256: "t1"},
			{Issuer: "https://iss.example", Subject: "s2", Algorithm: "ES256", PublicKeyThumbprintSHA256: "t1"},
			{Issuer: "https://iss.example", Subject: "s3", Algorithm: "ES256", PublicKeyThumbprintSHA256: "t1"},
		},
	}}, map[string]SAQuotaState{
		"sva_full": {AccountID: "acc_a", SvaID: "sva_full", CurrentCredentialCount: 22, MaxCredentials: 24},
	})
	if err != nil {
		t.Fatalf("PlanInlineMigration: %v", err)
	}
	if !plan.HasQuotaBlocker || !plan.QuotaProjections[0].ExceedsPeakQuota || plan.QuotaProjections[0].PeakUsed != 25 {
		t.Fatalf("expected peak 25 > 24 quota blocker, got %+v", plan)
	}
}

func TestEvaluateRollbackSafety_BlocksCrossAccountCollisionAndMissingFallback(t *testing.T) {
	t.Parallel()

	// 1. Cross-account (issuer, subject) collision cannot collapse into legacy global INLINE table.
	decConflict := EvaluateRollbackSafety([]ActiveBindingSummary{
		{
			AccountID:         "acc_1",
			ProviderID:        "wip_1",
			Issuer:            "https://token.actions.githubusercontent.com",
			Subject:           "repo:org/app:ref:refs/heads/main",
			CredentialID:      "cred_1",
			HasInlineFallback: true,
		},
		{
			AccountID:         "acc_2",
			ProviderID:        "wip_2",
			Issuer:            "https://token.actions.githubusercontent.com",
			Subject:           "repo:org/app:ref:refs/heads/main",
			CredentialID:      "cred_2",
			HasInlineFallback: true,
		},
	})
	if decConflict.SafeToDropProviderRef || len(decConflict.CrossAccountIssuerSubjectConflicts) != 1 {
		t.Fatalf("expected rollback blocked by cross-account (issuer,subject) conflict, got %+v", decConflict)
	}

	// 2. Missing INLINE fallback blocks rollback.
	decNoFallback := EvaluateRollbackSafety([]ActiveBindingSummary{
		{
			AccountID:         "acc_1",
			ProviderID:        "wip_1",
			Issuer:            "https://k8s.example",
			Subject:           "system:serviceaccount:ns:sa",
			CredentialID:      "cred_only_ref",
			HasInlineFallback: false,
		},
	})
	if decNoFallback.SafeToDropProviderRef || len(decNoFallback.BindingsWithoutInlineFallback) != 1 {
		t.Fatalf("expected rollback blocked by missing INLINE fallback, got %+v", decNoFallback)
	}

	// 3. Unique (issuer, subject) with active INLINE fallbacks is safe to roll back.
	decSafe := EvaluateRollbackSafety([]ActiveBindingSummary{
		{
			AccountID:         "acc_1",
			ProviderID:        "wip_1",
			Issuer:            "https://k8s.example",
			Subject:           "system:serviceaccount:ns:sa1",
			CredentialID:      "cred_1",
			HasInlineFallback: true,
		},
		{
			AccountID:         "acc_2",
			ProviderID:        "wip_2",
			Issuer:            "https://k8s.example",
			Subject:           "system:serviceaccount:ns:sa2",
			CredentialID:      "cred_2",
			HasInlineFallback: true,
		},
	})
	if !decSafe.SafeToDropProviderRef || len(decSafe.Blockers) != 0 {
		t.Fatalf("expected safe rollback when no conflicts and fallbacks exist, got %+v", decSafe)
	}
}
