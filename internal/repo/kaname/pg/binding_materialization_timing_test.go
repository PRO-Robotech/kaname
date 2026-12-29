// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingMaterializationTimingSource(t *testing.T) {
	const id = domain.AccessBindingID("test-binding")
	root := t.Context()
	marks := kaname.BindingPostCommitTiming{ScheduledNS: 1, StartedNS: 2, ReceiptNS: 3}
	forward := kaname.WithBindingPostCommitTiming(root, id, marks)
	queue := seed.WithBindingClaim(root, seed.BindingClaim{ID: id})
	for _, tt := range []struct {
		name string
		ctx  context.Context
		mode bindingStageMode
		want string
	}{
		{"direct forward", forward, bindingStageReconcile, "post_commit"},
		{"standalone reconcile", root, bindingStageReconcile, "other"},
		{"claimed sweep", queue, bindingStageSweep, "queue"},
		{"claimed convergence", queue, bindingStageConverge, "queue"},
		{"queue with a caller marker", seed.WithBindingClaim(forward, seed.BindingClaim{ID: id}), bindingStageReconcile, "queue"},
		{"unclaimed sweep", root, bindingStageSweep, "sweep"},
		{"unclaimed convergence", root, bindingStageConverge, "sweep"},
		{"sweep with a caller marker", forward, bindingStageSweep, "sweep"},
		{"different binding marker", kaname.WithBindingPostCommitTiming(root, "another-binding", marks), bindingStageReconcile, "other"},
		{"different binding claim", seed.WithBindingClaim(root, seed.BindingClaim{ID: "another-binding"}), bindingStageSweep, "sweep"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := newBindingMaterializationTiming(tt.ctx, id, tt.mode)
			require.Equal(t, tt.want, got.Source)
			if tt.want == "post_commit" {
				require.Equal(t, marks.ScheduledNS, got.ScheduledNS)
				require.Equal(t, marks.StartedNS, got.StartedNS)
				require.Equal(t, marks.ReceiptNS, got.ReceiptNS)
			} else {
				require.Zero(t, got.ScheduledNS)
				require.Zero(t, got.StartedNS)
				require.Zero(t, got.ReceiptNS)
			}
		})
	}
}

func bindingMaterializationFixture() domain.AccessBinding {
	return domain.AccessBinding{
		ID: "test-binding", SubjectType: domain.SubjectTypeUser, SubjectID: "test-recipient",
		Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: "test-recipient"}},
		RoleID:   "test-role", ResourceType: "account", ResourceID: "test-account", Scope: domain.ScopeAccount,
		Status: domain.AccessBindingStatusActive, GrantedByUserID: "test-grantor",
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: "test-project"}}},
	}
}

func TestBindingMaterializationTimingTarget(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*domain.AccessBinding, *domain.AccessBinding)
	}{
		{"inactive snapshot", func(s, _ *domain.AccessBinding) { s.Status = domain.AccessBindingStatusRevoked }},
		{"inactive writer", func(_, w *domain.AccessBinding) { w.Status = domain.AccessBindingStatusRevoked }},
		{"multi subject", func(s, _ *domain.AccessBinding) {
			s.Subjects = append(s.Subjects, domain.Subject{Type: domain.SubjectTypeUser, ID: "another-user"})
		}},
		{"subject projection mismatch", func(s, _ *domain.AccessBinding) { s.Subjects[0].ID = "another-user" }},
		{"different writer subject", func(_, w *domain.AccessBinding) { w.SubjectID = "another-user" }},
		{"group subject", func(s, w *domain.AccessBinding) {
			s.SubjectType, w.SubjectType, s.Subjects[0].Type = domain.SubjectTypeGroup, domain.SubjectTypeGroup, domain.SubjectTypeGroup
		}},
		{"multi target", func(s, _ *domain.AccessBinding) {
			s.Target.Resources = append(s.Target.Resources, domain.ResourceRef{Type: "iam.project", ID: "another-project"})
		}},
		{"different writer target", func(_, w *domain.AccessBinding) { w.Target.Resources[0].ID = "another-project" }},
		{"wildcard target", func(s, w *domain.AccessBinding) { s.Target.Resources[0].ID, w.Target.Resources[0].ID = "*", "*" }},
		{"another scope", func(s, w *domain.AccessBinding) { s.Scope, w.Scope = domain.ScopeProject, domain.ScopeProject }},
		{"different writer binding", func(_, w *domain.AccessBinding) { w.ID = "another-binding" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snapshot, writer := bindingMaterializationFixture(), bindingMaterializationFixture()
			tt.change(&snapshot, &writer)
			var attempt bindingMaterializationAttempt
			attempt.setTarget("test-binding", snapshot, writer)
			require.Empty(t, attempt.target)
		})
	}
}

func TestBindingMaterializationTimingRequiresExactInsert(t *testing.T) {
	b := bindingMaterializationFixture()
	var attempt bindingMaterializationAttempt
	attempt.setTarget(b.ID, b, b)
	want := reconcile.EmittedTupleRef{
		BindingID: b.ID,
		Member:    reconcile.MemberCoord{ObjectType: "iam.project", ObjectID: "test-project"},
		Tuple:     domain.MembershipTuple{User: "user:test-recipient", Relation: "v_get", Object: "project:test-project"},
	}
	require.Equal(t, want, attempt.target)
	otherBinding, otherMember, otherUser, otherRelation, otherObject := want, want, want, want, want
	otherBinding.BindingID = "another-binding"
	otherMember.Member.ObjectID = "another-project"
	otherUser.Tuple.User = "user:another-recipient"
	otherRelation.Tuple.Relation = "v_list"
	otherObject.Tuple.Object = "project:another-project"
	for _, tt := range []struct {
		name string
		refs []reconcile.EmittedTupleRef
		tag  string
		want int64
	}{
		{"new row", []reconcile.EmittedTupleRef{want}, "INSERT 0 1", 100},
		{"deduplicated rows", []reconcile.EmittedTupleRef{want, want}, "INSERT 0 1", 100},
		{"complete mixed batch", []reconcile.EmittedTupleRef{want, otherBinding}, "INSERT 0 2", 100},
		{"conflict do nothing", []reconcile.EmittedTupleRef{want}, "INSERT 0 0", 0},
		{"ambiguous mixed batch", []reconcile.EmittedTupleRef{want, otherBinding}, "INSERT 0 1", 0},
		{"wrong command tag", []reconcile.EmittedTupleRef{want}, "UPDATE 1", 0},
		{"wrong key", []reconcile.EmittedTupleRef{otherBinding, otherMember, otherUser, otherRelation, otherObject}, "INSERT 0 5", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sample := attempt
			command := reconcile.BindingCommand{Kind: "record", Refs: tt.refs}
			_, args, _, supported := bindingCommandBatchBody(command)
			require.True(t, supported)
			sample.observeInsert(command, len(args[0].([]string)), pgconn.NewCommandTag(tt.tag), 100)
			require.Equal(t, tt.want, sample.timing.InsertedNS)
		})
	}

	command := reconcile.BindingCommand{Kind: "record", Refs: []reconcile.EmittedTupleRef{want}}
	attempt.observeInsert(command, 1, pgconn.NewCommandTag("INSERT 0 1"), 100)
	attempt.observeForget(reconcile.BindingCommand{
		Kind: "forget", Binding: b.ID, Rows: []reconcile.LedgerRow{{Member: want.Member, Tuple: want.Tuple}},
	})
	attempt.observeInsert(command, 1, pgconn.NewCommandTag("INSERT 0 1"), 101)
	require.Zero(t, attempt.timing.InsertedNS)
}

func TestBindingMaterializationTimingLogSchema(t *testing.T) {
	b := bindingMaterializationFixture()
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	reconcileStart := bindingMaterializationTiming{Source: "queue", ReconcileNS: 10}
	failed := reconcileStart.startAttempt(1)
	failed.setTarget(b.ID, b, b)
	failed.timing.InsertedNS = 18
	failed.logCommitted(t.Context(), log, b.ID)
	require.Empty(t, logs.String(), "an insert without COMMIT ACK is not a winner")

	winner := reconcileStart.startAttempt(2)
	require.Zero(t, winner.timing.InsertedNS, "failed-attempt state must never reach the next attempt")
	winner.setTarget(b.ID, b, b)
	winner.timing.AttemptNS, winner.timing.PrimaryReadyNS, winner.timing.VerifyNS = 11, 12, 13
	winner.timing.VerifiedNS, winner.timing.FenceNS, winner.timing.FencedNS = 14, 15, 16
	winner.timing.ApplyNS, winner.timing.SendNS, winner.timing.AckNS = 17, 19, 20
	winner.logCommitted(t.Context(), log, b.ID)
	require.Empty(t, logs.String(), "a no-op COMMIT is not a winner")
	winner.timing.InsertedNS = 21
	winner.logCommitted(t.Context(), log, b.ID)
	require.Empty(t, logs.String(), "disordered clock marks are omitted")
	winner.timing.InsertedNS = 18
	winner.logCommitted(t.Context(), log, b.ID)

	var record struct {
		Level  string         `json:"level"`
		Msg    string         `json:"msg"`
		Timing map[string]any `json:"timing"`
	}
	require.NoError(t, json.Unmarshal(logs.Bytes(), &record))
	require.Equal(t, "INFO", record.Level)
	require.Equal(t, "binding materialization timing", record.Msg)
	require.Equal(t, map[string]any{
		"binding_sha256": kaname.BindingEvidenceDigest("binding", string(b.ID)),
		"source":         "queue", "attempt": float64(2), "scheduled_ns": float64(0), "started_ns": float64(0), "receipt_ns": float64(0),
		"reconcile_ns": float64(10), "attempt_ns": float64(11), "primary_ready_ns": float64(12), "verify_ns": float64(13),
		"verified_ns": float64(14), "fence_ns": float64(15), "fenced_ns": float64(16), "apply_ns": float64(17),
		"inserted_ns": float64(18), "send_ns": float64(19), "ack_ns": float64(20),
	}, record.Timing)
	for _, raw := range []string{string(b.ID), string(b.SubjectID), string(b.RoleID), b.ResourceID, string(b.GrantedByUserID), b.Target.Resources[0].ID} {
		require.NotContains(t, logs.String(), raw)
	}
}
