// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"log/slog"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only this value is logged. The ledger key stays in the attempt that checks
// the command tag and is never included in the log record.
type bindingMaterializationTiming struct {
	BindingSHA256  string `json:"binding_sha256"`
	Source         string `json:"source"`
	Attempt        int    `json:"attempt"`
	ScheduledNS    int64  `json:"scheduled_ns"`
	StartedNS      int64  `json:"started_ns"`
	ReceiptNS      int64  `json:"receipt_ns"`
	ReconcileNS    int64  `json:"reconcile_ns"`
	AttemptNS      int64  `json:"attempt_ns"`
	PrimaryReadyNS int64  `json:"primary_ready_ns"`
	VerifyNS       int64  `json:"verify_ns"`
	VerifiedNS     int64  `json:"verified_ns"`
	FenceNS        int64  `json:"fence_ns"`
	FencedNS       int64  `json:"fenced_ns"`
	ApplyNS        int64  `json:"apply_ns"`
	InsertedNS     int64  `json:"inserted_ns"`
	SendNS         int64  `json:"send_ns"`
	AckNS          int64  `json:"ack_ns"`
}

type bindingMaterializationAttempt struct {
	timing bindingMaterializationTiming
	target reconcile.EmittedTupleRef
}

func newBindingMaterializationTiming(ctx context.Context, id domain.AccessBindingID, mode bindingStageMode) bindingMaterializationTiming {
	timing := bindingMaterializationTiming{ReconcileNS: kaname.BindingClockNS()}
	if claim, queued := seed.BindingClaimFromContext(ctx); queued && claim.ID == id {
		timing.Source = "queue"
	} else if marks, forward := kaname.BindingPostCommitTimingFromContext(ctx, id); forward && mode == bindingStageReconcile {
		timing.Source = "post_commit"
		timing.ScheduledNS, timing.StartedNS, timing.ReceiptNS = marks.ScheduledNS, marks.StartedNS, marks.ReceiptNS
	} else if mode.background() {
		timing.Source = "sweep"
	} else {
		timing.Source = "other"
	}
	return timing
}

func (t bindingMaterializationTiming) startAttempt(n int) *bindingMaterializationAttempt {
	t.Attempt = n
	t.AttemptNS = kaname.BindingClockNS()
	return &bindingMaterializationAttempt{timing: t}
}

func (a *bindingMaterializationAttempt) setTarget(id domain.AccessBindingID, snapshot, locked domain.AccessBinding) {
	if !bindingHasExplicitProjectTarget(snapshot) || !bindingHasExplicitProjectTarget(locked) ||
		snapshot.Status != domain.AccessBindingStatusActive || locked.Status != domain.AccessBindingStatusActive ||
		snapshot.ID != id || locked.ID != id || snapshot.Target.AllInScope || locked.Target.AllInScope ||
		snapshot.ResourceType != "account" || locked.ResourceType != "account" ||
		snapshot.ResourceID == "" || locked.ResourceID != snapshot.ResourceID ||
		snapshot.GrantedByUserID == "" || locked.GrantedByUserID != snapshot.GrantedByUserID ||
		snapshot.RoleID == "" || locked.RoleID != snapshot.RoleID ||
		snapshot.SubjectType != domain.SubjectTypeUser || locked.SubjectType != domain.SubjectTypeUser ||
		snapshot.SubjectID == "" || snapshot.SubjectID == "*" || locked.SubjectID != snapshot.SubjectID ||
		len(snapshot.Subjects) != 1 || snapshot.Subjects[0] != (domain.Subject{Type: domain.SubjectTypeUser, ID: snapshot.SubjectID}) {
		return
	}
	project := snapshot.Target.Resources[0]
	if project.ID == "" || project.ID == "*" || locked.Target.Resources[0] != project {
		return
	}
	a.target = reconcile.EmittedTupleRef{
		BindingID: id,
		Member:    reconcile.MemberCoord{ObjectType: project.Type, ObjectID: project.ID},
		Tuple: domain.MembershipTuple{
			User:     domain.FGASubjectRef(string(snapshot.SubjectType), string(snapshot.SubjectID)),
			Relation: "v_get",
			Object:   "project:" + project.ID,
		},
	}
}

// The binding batch deduplicates on the full ledger key. If even one of
// those rows conflicts, its aggregate tag cannot identify the inserted keys.
func (a *bindingMaterializationAttempt) observeInsert(command reconcile.BindingCommand, uniqueRows int, tag pgconn.CommandTag, insertedNS int64) {
	if a.target.BindingID == "" || a.timing.InsertedNS != 0 ||
		command.Kind != "record" || !tag.Insert() || uniqueRows == 0 ||
		tag.RowsAffected() != int64(uniqueRows) || !slices.Contains(command.Refs, a.target) {
		return
	}
	a.timing.InsertedNS = insertedNS
}

func (a *bindingMaterializationAttempt) observeForget(command reconcile.BindingCommand) {
	if a.target.BindingID == "" || command.Kind != "forget" || command.Binding != a.target.BindingID {
		return
	}
	if slices.Contains(command.Rows, reconcile.LedgerRow{Member: a.target.Member, Tuple: a.target.Tuple}) {
		// This program may remove the exact key. Do not attribute it even
		// if a later command inserts the key again in the same transaction.
		a.target = reconcile.EmittedTupleRef{}
		a.timing.InsertedNS = 0
	}
}

func (a *bindingMaterializationAttempt) logCommitted(ctx context.Context, logger *slog.Logger, id domain.AccessBindingID) {
	t := a.timing
	if a.target.BindingID != id || t.InsertedNS <= 0 || t.AckNS <= 0 || t.Attempt < 1 || t.Attempt > 32 {
		return
	}
	marks := []int64{t.ReconcileNS, t.AttemptNS, t.PrimaryReadyNS, t.VerifyNS, t.VerifiedNS, t.FenceNS,
		t.FencedNS, t.ApplyNS, t.InsertedNS, t.SendNS, t.AckNS}
	if t.Source == "post_commit" {
		marks = append([]int64{t.ScheduledNS, t.StartedNS, t.ReceiptNS}, marks...)
	}
	if marks[0] <= 0 || !slices.IsSorted(marks) {
		return
	}
	t.BindingSHA256 = kaname.BindingEvidenceDigest("binding", string(id))
	logger.InfoContext(ctx, "binding materialization timing", "timing", t)
}
