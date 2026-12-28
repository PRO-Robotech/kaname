// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// DefaultSAKeyQuotaCeiling is the default per-service-account credential limit
// referenced in 08-migration-acceptance.md ("четыре места из 24").
const DefaultSAKeyQuotaCeiling = 24

// InlineTrustEntry is one trusted (issuer, subject, algorithm, key thumbprint)
// element inside a legacy INLINE federated credential.
type InlineTrustEntry struct {
	Issuer                    string
	Subject                   string
	Algorithm                 string
	PublicKeyThumbprintSHA256 string
	TrustRootLabel            string
}

// InlineCredentialRecord represents one legacy INLINE federated SA credential
// inventoried prior to INLINE -> PROVIDER_REF migration (kaname#1192).
type InlineCredentialRecord struct {
	CredentialID      string
	AccountID         string
	SvaID             string
	ExpiresAt         *time.Time
	DeclaredAudiences []string
	LastUsedAt        *time.Time
	Entries           []InlineTrustEntry
}

// SAQuotaState reports current credential occupancy and ceiling for one SA.
type SAQuotaState struct {
	AccountID              string
	SvaID                  string
	CurrentCredentialCount int
	MaxCredentials         int
}

// ProviderCandidate is a proposed external issuer / policy target scoped to one
// account and one exact (issuer, algorithm, key thumbprint) trust domain.
// Distinct key thumbprints under the same issuer are NEVER auto-merged.
type ProviderCandidate struct {
	AccountID                     string
	Issuer                        string
	Algorithm                     string
	PublicKeyThumbprintSHA256     string
	TrustRootLabels               []string
	Subjects                      []string
	SourceCredentialIDs           []string
	RequiresExplicitMergeApproval bool
	MergeWarning                  string
}

// SAQuotaProjection calculates transition peak and post-migration credential
// occupancy per service account (08-migration-acceptance.md).
type SAQuotaProjection struct {
	AccountID                  string
	SvaID                      string
	CurrentUsed                int
	MaxQuota                   int
	InlineCredentialsToReplace int
	NewProviderRefCount        int
	PeakUsed                   int
	PostMigrationUsed          int
	ExceedsPeakQuota           bool
}

// DualPathRevokeAction documents the emergency revocation obligation while both
// legacy INLINE and new PROVIDER_REF paths remain active for the same workload.
type DualPathRevokeAction struct {
	AccountID              string
	SvaID                  string
	InlineCredentialID     string
	BundledSubjectCount    int
	AffectsSiblingSubjects bool
	MigratedSubjects       []string
	Warning                string
}

// MigrationPlan is the deterministic per-account INLINE -> PROVIDER_REF plan.
type MigrationPlan struct {
	AccountID                    string
	ActiveInlineCount            int
	ExpiredInlineCount           int
	TotalActiveSubjects          int
	ProviderCandidates           []ProviderCandidate
	QuotaProjections             []SAQuotaProjection
	DualPathRevokeActions        []DualPathRevokeAction
	HasQuotaBlocker              bool
	HasUnapprovedMultiRootIssuer bool
}

// ActiveBindingSummary summarizes one active PROVIDER_REF binding for rollback
// safety evaluation (08-migration-acceptance.md § "Перенос данных" #6).
type ActiveBindingSummary struct {
	AccountID         string
	ProviderID        string
	Issuer            string
	Subject           string
	CredentialID      string
	HasInlineFallback bool
}

// RollbackDecision reports whether reverting from PROVIDER_REF back to the
// legacy INLINE-only schema is provably safe without data loss.
type RollbackDecision struct {
	SafeToDropProviderRef              bool
	CrossAccountIssuerSubjectConflicts []string
	BindingsWithoutInlineFallback      []string
	Blockers                           []string
}

type providerGroupKey struct {
	issuer     string
	algorithm  string
	thumbprint string
}

// PlanInlineMigration builds a deterministic per-account migration plan from
// inventoried legacy INLINE credentials without ever auto-merging distinct key
// thumbprints under the same issuer (08-migration-acceptance.md, kaname#1192).
func PlanInlineMigration(
	now time.Time,
	accountID string,
	creds []InlineCredentialRecord,
	quotas map[string]SAQuotaState,
) (MigrationPlan, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return MigrationPlan{}, fmt.Errorf("%w: accountID is required", ErrInvalidArgument)
	}
	now = now.UTC()

	plan := MigrationPlan{AccountID: accountID}

	type groupAcc struct {
		labels   map[string]struct{}
		subjects map[string]struct{}
		credIDs  map[string]struct{}
	}
	groups := make(map[providerGroupKey]*groupAcc)
	issuerGroups := make(map[string]int)

	type saAcc struct {
		inlineCount int
		subjects    map[string]struct{}
	}
	saWork := make(map[string]*saAcc)

	for _, cred := range creds {
		if cred.AccountID != accountID {
			return MigrationPlan{}, fmt.Errorf("%w: credential %q belongs to account %q, expected %q",
				ErrInvalidArgument, cred.CredentialID, cred.AccountID, accountID)
		}
		if cred.ExpiresAt != nil && !now.Before(cred.ExpiresAt.UTC()) {
			plan.ExpiredInlineCount++
			continue
		}
		plan.ActiveInlineCount++

		sa := saWork[cred.SvaID]
		if sa == nil {
			sa = &saAcc{subjects: make(map[string]struct{})}
			saWork[cred.SvaID] = sa
		}
		sa.inlineCount++

		credSubjects := make(map[string]struct{}, len(cred.Entries))
		for _, entry := range cred.Entries {
			iss := strings.TrimSpace(entry.Issuer)
			sub := strings.TrimSpace(entry.Subject)
			alg := strings.TrimSpace(entry.Algorithm)
			thumb := strings.TrimSpace(entry.PublicKeyThumbprintSHA256)
			if iss == "" || sub == "" || alg == "" || thumb == "" {
				return MigrationPlan{}, fmt.Errorf("%w: credential %q has incomplete INLINE trust entry",
					ErrInvalidArgument, cred.CredentialID)
			}
			gk := providerGroupKey{issuer: iss, algorithm: alg, thumbprint: thumb}
			ga := groups[gk]
			if ga == nil {
				ga = &groupAcc{
					labels:   make(map[string]struct{}),
					subjects: make(map[string]struct{}),
					credIDs:  make(map[string]struct{}),
				}
				groups[gk] = ga
				issuerGroups[iss]++
			}
			if lbl := strings.TrimSpace(entry.TrustRootLabel); lbl != "" {
				ga.labels[lbl] = struct{}{}
			}
			ga.subjects[sub] = struct{}{}
			ga.credIDs[cred.CredentialID] = struct{}{}

			subKey := iss + "\x00" + sub
			sa.subjects[subKey] = struct{}{}
			credSubjects[sub] = struct{}{}
			plan.TotalActiveSubjects++
		}

		subList := sortedMapKeys(credSubjects)
		action := DualPathRevokeAction{
			AccountID:              accountID,
			SvaID:                  cred.SvaID,
			InlineCredentialID:     cred.CredentialID,
			BundledSubjectCount:    len(cred.Entries),
			AffectsSiblingSubjects: len(cred.Entries) > 1,
			MigratedSubjects:       subList,
		}
		if action.AffectsSiblingSubjects {
			action.Warning = fmt.Sprintf(
				"INLINE credential %s bundles %d subjects; emergency revoke during dual-path transition must revoke both the new PROVIDER_REF binding and this INLINE credential (which impacts all %d sibling subjects unless remaining %d are cut over first)",
				cred.CredentialID, len(cred.Entries), len(cred.Entries), len(cred.Entries)-1,
			)
		} else {
			action.Warning = fmt.Sprintf(
				"Emergency revoke during dual-path transition must revoke both the new PROVIDER_REF binding and INLINE credential %s",
				cred.CredentialID,
			)
		}
		plan.DualPathRevokeActions = append(plan.DualPathRevokeActions, action)
	}

	// Build deterministic provider candidates without auto-merging distinct thumbprints.
	groupKeys := make([]providerGroupKey, 0, len(groups))
	for k := range groups {
		groupKeys = append(groupKeys, k)
	}
	slices.SortFunc(groupKeys, func(a, b providerGroupKey) int {
		if a.issuer != b.issuer {
			return strings.Compare(a.issuer, b.issuer)
		}
		if a.algorithm != b.algorithm {
			return strings.Compare(a.algorithm, b.algorithm)
		}
		return strings.Compare(a.thumbprint, b.thumbprint)
	})

	for _, gk := range groupKeys {
		ga := groups[gk]
		multiRoot := issuerGroups[gk.issuer] > 1
		cand := ProviderCandidate{
			AccountID:                     accountID,
			Issuer:                        gk.issuer,
			Algorithm:                     gk.algorithm,
			PublicKeyThumbprintSHA256:     gk.thumbprint,
			TrustRootLabels:               sortedMapKeys(ga.labels),
			Subjects:                      sortedMapKeys(ga.subjects),
			SourceCredentialIDs:           sortedMapKeys(ga.credIDs),
			RequiresExplicitMergeApproval: multiRoot,
		}
		if multiRoot {
			plan.HasUnapprovedMultiRootIssuer = true
			cand.MergeWarning = fmt.Sprintf(
				"issuer %q appears with %d distinct (algorithm, key thumbprint) trust roots in account %s; keep separate provider/policy registrations or obtain explicit approval before widening trust",
				gk.issuer, issuerGroups[gk.issuer], accountID,
			)
		}
		plan.ProviderCandidates = append(plan.ProviderCandidates, cand)
	}

	// Compute deterministic per-SA peak & post-migration quota projections.
	saIDs := make([]string, 0, len(saWork))
	for saID := range saWork {
		saIDs = append(saIDs, saID)
	}
	slices.Sort(saIDs)

	for _, saID := range saIDs {
		work := saWork[saID]
		q := quotas[saID]
		maxQuota := q.MaxCredentials
		if maxQuota <= 0 {
			maxQuota = DefaultSAKeyQuotaCeiling
		}
		currentUsed := q.CurrentCredentialCount
		if currentUsed < work.inlineCount {
			currentUsed = work.inlineCount
		}
		newRefs := len(work.subjects)
		peak := currentUsed + newRefs
		post := currentUsed - work.inlineCount + newRefs
		exceeds := peak > maxQuota
		if exceeds {
			plan.HasQuotaBlocker = true
		}
		plan.QuotaProjections = append(plan.QuotaProjections, SAQuotaProjection{
			AccountID:                  accountID,
			SvaID:                      saID,
			CurrentUsed:                currentUsed,
			MaxQuota:                   maxQuota,
			InlineCredentialsToReplace: work.inlineCount,
			NewProviderRefCount:        newRefs,
			PeakUsed:                   peak,
			PostMigrationUsed:          post,
			ExceedsPeakQuota:           exceeds,
		})
	}

	slices.SortFunc(plan.DualPathRevokeActions, func(a, b DualPathRevokeAction) int {
		if a.SvaID != b.SvaID {
			return strings.Compare(a.SvaID, b.SvaID)
		}
		return strings.Compare(a.InlineCredentialID, b.InlineCredentialID)
	})

	return plan, nil
}

// EvaluateRollbackSafety verifies whether rolling back from PROVIDER_REF to the
// legacy INLINE-only model is safe without silent data loss or access outage
// (08-migration-acceptance.md § "Перенос данных" #6).
func EvaluateRollbackSafety(bindings []ActiveBindingSummary) RollbackDecision {
	decision := RollbackDecision{SafeToDropProviderRef: true}

	accountsByIssSub := make(map[string]map[string]struct{})
	noFallback := make(map[string]struct{})

	for _, b := range bindings {
		key := strings.TrimSpace(b.Issuer) + " | " + strings.TrimSpace(b.Subject)
		accs := accountsByIssSub[key]
		if accs == nil {
			accs = make(map[string]struct{})
			accountsByIssSub[key] = accs
		}
		accs[b.AccountID] = struct{}{}

		if !b.HasInlineFallback {
			noFallback[fmt.Sprintf("%s/%s (%s)", b.AccountID, b.CredentialID, key)] = struct{}{}
		}
	}

	for key, accs := range accountsByIssSub {
		if len(accs) > 1 {
			accList := sortedMapKeys(accs)
			conflict := fmt.Sprintf("%s shared by accounts [%s]", key, strings.Join(accList, ", "))
			decision.CrossAccountIssuerSubjectConflicts = append(decision.CrossAccountIssuerSubjectConflicts, conflict)
		}
	}
	slices.Sort(decision.CrossAccountIssuerSubjectConflicts)

	decision.BindingsWithoutInlineFallback = sortedMapKeys(noFallback)

	if len(decision.CrossAccountIssuerSubjectConflicts) > 0 {
		decision.Blockers = append(decision.Blockers,
			fmt.Sprintf("cannot collapse %d cross-account (issuer, subject) collisions into legacy global INLINE unique table without data loss",
				len(decision.CrossAccountIssuerSubjectConflicts)))
	}
	if len(decision.BindingsWithoutInlineFallback) > 0 {
		decision.Blockers = append(decision.Blockers,
			fmt.Sprintf("%d active PROVIDER_REF bindings have no active INLINE fallback credential",
				len(decision.BindingsWithoutInlineFallback)))
	}
	decision.SafeToDropProviderRef = len(decision.Blockers) == 0
	return decision
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
