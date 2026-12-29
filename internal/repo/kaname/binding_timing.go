// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// BindingTiming is opt-in diagnostic data for one Create command. No
// principal, request, query, raw identifier or credential enters the record.
// The request hands this record to the single dispatch after admission.
// Nothing is read back from it to decide, perform or acknowledge a write.
type BindingTiming struct {
	BindingSHA256   string                   `json:"binding_sha256"`
	OperationSHA256 string                   `json:"operation_sha256"`
	AdmissionSendNS int64                    `json:"admission_send_ns"`
	AdmissionEndNS  int64                    `json:"admission_end_ns"`
	ClaimNS         int64                    `json:"claim_ns"`
	WorkerNS        int64                    `json:"worker_ns"`
	Truncated       bool                     `json:"truncated"`
	Attempts        []*BindingDecisionTiming `json:"attempts"`
}

// Each returned attempt belongs to a single RR/RC execution, including an
// attempt which is rolled back and retried. Missing observations stay zero.
type BindingDecisionTiming struct {
	StartNS             int64  `json:"start_ns"`
	PoolReadyNS         int64  `json:"pool_ready_ns"`
	RRStartNS           int64  `json:"rr_start_ns"`
	RRDoneNS            int64  `json:"rr_done_ns"`
	RCStartNS           int64  `json:"rc_start_ns"`
	AuthorityStartNS    int64  `json:"authority_start_ns"`
	AuthorityDoneNS     int64  `json:"authority_done_ns"`
	ProtectedNS         int64  `json:"protected_ns"`
	FinalizedNS         int64  `json:"finalized_ns"`
	ApplyStartNS        int64  `json:"apply_start_ns"`
	AppliedNS           int64  `json:"applied_ns"`
	EffectNS            int64  `json:"effect_ns"`
	SendNS              int64  `json:"send_ns"`
	EndNS               int64  `json:"end_ns"`
	CheckOnly           bool   `json:"check_only"`
	Rollback            bool   `json:"rollback"`
	Commit              bool   `json:"commit"`
	Effect              bool   `json:"effect"`
	SameBackend         bool   `json:"same_backend"`
	LoginVerified       bool   `json:"login_verified"`
	PublicationVerified bool   `json:"publication_verified"`
	Authority           bool   `json:"authority"`
	Audit               bool   `json:"audit"`
	Outbox              bool   `json:"outbox"`
	Entry               string `json:"entry"`
	IdentitySHA256      string `json:"identity_sha256"`
	LoginSHA256         string `json:"login_sha256"`
}

type bindingTimingContextKey struct{}
type bindingDecisionTimingContextKey struct{}

// Keep domains disjoint and correlate only the server-issued keys. These
// tokens are for the local observer and are not proof of authorization.
func BindingEvidenceDigest(kind, id string) string {
	sum := sha256.Sum256([]byte("kaname.binding.timing.v1\x00" + kind + "\x00" + id))
	return hex.EncodeToString(sum[:])
}

func BindingIdentityDigest(model, catalog, projector string) string {
	return BindingEvidenceDigest("identity", strings.Join([]string{model, catalog, projector}, "\x00"))
}

func WithBindingTiming(ctx context.Context, timing *BindingTiming) context.Context {
	if timing == nil {
		return ctx
	}
	return context.WithValue(ctx, bindingTimingContextKey{}, timing)
}

func BindingTimingFromContext(ctx context.Context) *BindingTiming {
	t, _ := ctx.Value(bindingTimingContextKey{}).(*BindingTiming)
	return t
}

func BeginBindingDecisionTiming(ctx context.Context, checkOnly bool) (context.Context, *BindingDecisionTiming) {
	t := BindingTimingFromContext(ctx)
	if t == nil {
		return ctx, nil
	}
	// Cap the JSON record even on error paths with nested retries. A lost
	// attempt must be distinguishable from a complete diagnostic.
	if len(t.Attempts) >= 12 {
		t.Truncated = true
		return ctx, nil
	}
	a := &BindingDecisionTiming{StartNS: BindingClockNS(), CheckOnly: checkOnly}
	t.Attempts = append(t.Attempts, a)
	return context.WithValue(ctx, bindingDecisionTimingContextKey{}, a), a
}

func BindingDecisionTimingFromContext(ctx context.Context) *BindingDecisionTiming {
	attempt, _ := ctx.Value(bindingDecisionTimingContextKey{}).(*BindingDecisionTiming)
	return attempt
}
