// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (p *BindingStageParticipant) WithdrawBinding(ctx context.Context, id domain.AccessBindingID, kind kaname.BindingWithdrawalKind, actor string, before func(context.Context, kaname.Writer, clients.RelationStore, domain.AccessBinding) error, after func(context.Context, kaname.Writer, domain.AccessBinding) error) (domain.AccessBinding, error) {
	if p == nil || id == "" || kind < kaname.BindingWithdrawalDelete || kind > kaname.BindingWithdrawalExpiry {
		return domain.AccessBinding{}, kaname.ErrInvalidAuthorityFencePlan
	}
	if kind != kaname.BindingWithdrawalExpiry && (before == nil || after == nil) {
		return domain.AccessBinding{}, kaname.ErrInvalidAuthorityFencePlan
	}
	return runBindingWithdrawalAttempts(ctx, kind, func(conflict *bindingWithdrawalConflict) (domain.AccessBinding, error) {
		return p.withdrawBindingOnce(ctx, id, kind, actor, before, after, conflict)
	})
}

// bindingWithdrawalConflict carries only a fixed phase and a verified SQLSTATE.
type bindingWithdrawalConflict struct {
	Phase    string `json:"phase"`
	SQLState string `json:"sqlstate"`
}

func (c *bindingWithdrawalConflict) setPhase(phase string) {
	if c != nil {
		c.Phase = phase
	}
}

func runBindingWithdrawalAttempts(ctx context.Context, kind kaname.BindingWithdrawalKind, once func(*bindingWithdrawalConflict) (domain.AccessBinding, error)) (domain.AccessBinding, error) {
	publicWithdrawal := kind == kaname.BindingWithdrawalDelete || kind == kaname.BindingWithdrawalRevoke
	allSerializationConflicts := publicWithdrawal
	var conflicts [authorityEntryAttempts]bindingWithdrawalConflict
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return domain.AccessBinding{}, err
		}
		var conflict *bindingWithdrawalConflict
		if publicWithdrawal {
			conflict = &conflicts[attempt]
		}
		out, err := once(conflict)
		if err == nil {
			return out, nil
		}
		if preparedCleanupFailed(err) {
			return domain.AccessBinding{}, err
		}
		// The public retry marker requires a raw PostgreSQL serialization failure on every attempt.
		serialized := rawSerializationFailure(err)
		allSerializationConflicts = allSerializationConflicts && serialized
		if conflict != nil && serialized {
			conflict.SQLState = "40001"
		}
		last = err
		var pe *pgconn.PgError
		if !errors.Is(err, kaname.ErrAuthorityClassificationChanged) && !errors.Is(err, iamerr.ErrAborted) && status.Code(err) != codes.Aborted && (!errors.As(err, &pe) || (pe.Code != "40001" && pe.Code != "40P01")) {
			return domain.AccessBinding{}, err
		}
		if attempt+1 < authorityEntryAttempts {
			// The previous attempt has released its snapshot, writer and spool.
			if err := shared.WaitSerializationRetry(ctx, last, attempt+1); err != nil {
				return domain.AccessBinding{}, err
			}
		}
	}
	if allSerializationConflicts && ctx.Err() == nil {
		message := "binding delete serialization retry budget exhausted"
		if kind == kaname.BindingWithdrawalRevoke {
			message = "binding revoke serialization retry budget exhausted"
		}
		slog.WarnContext(ctx, message, "serialization_conflicts", conflicts)
		return domain.AccessBinding{}, iamerr.Wrapf(iamerr.ErrAborted, "%w", preparedAttemptsExhausted{preparedConflict{cause: last}})
	}
	return domain.AccessBinding{}, fmt.Errorf("binding withdrawal retry exhausted: %w", errors.Join(iamerr.ErrAborted, last))
}
func (p *BindingStageParticipant) withdrawBindingOnce(ctx context.Context, id domain.AccessBindingID, kind kaname.BindingWithdrawalKind, actor string, before func(context.Context, kaname.Writer, clients.RelationStore, domain.AccessBinding) error, after func(context.Context, kaname.Writer, domain.AccessBinding) error, conflict *bindingWithdrawalConflict) (_ domain.AccessBinding, err error) {
	conflict.setPhase("discover-withdrawal")
	stage, err := p.stageWithdrawal(ctx, bindingWithdrawalSelection{BindingID: id, requirePolicy: kind != kaname.BindingWithdrawalExpiry, global: kind == kaname.BindingWithdrawalDelete})
	if kind == kaname.BindingWithdrawalExpiry && errors.Is(err, iamerr.ErrNotFound) {
		return domain.AccessBinding{}, nil
	}
	if err != nil {
		return domain.AccessBinding{}, err
	}
	defer stage.close()
	stage.conflict = conflict
	conflict.setPhase("enter-writer")
	w, err := stage.open(ctx, p.owner, "participant")
	if err != nil {
		return domain.AccessBinding{}, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		rollbackErr := w.Rollback(cleanup)
		if err != nil {
			err = preparedEntryFailure(err, rollbackErr)
		}
	}()
	conflict.setPhase("lock-bindings")
	if err = stage.lockBindings(ctx, w); err != nil {
		return domain.AccessBinding{}, err
	}
	conflict.setPhase("read-locked-binding")
	current, err := w.AccessBindings().Get(ctx, id)
	if err != nil {
		return domain.AccessBinding{}, err
	}
	mode := map[kaname.BindingWithdrawalKind]string{kaname.BindingWithdrawalDelete: "delete", kaname.BindingWithdrawalRevoke: "revoke", kaname.BindingWithdrawalExpiry: "expiry"}[kind]
	conflict.setPhase("prepare-sequence")
	if err = stage.prepareSequenceProgram(ctx, w, mode, string(id), actor); err != nil {
		return domain.AccessBinding{}, err
	}
	// Epoch удерживает ровно тот же полный source graph. Финальное время — после
	// advisory/deactivation row waits; TTL не судится по времени начала TX.
	if err = stage.recheck(ctx, w, "recheck"); err != nil {
		return domain.AccessBinding{}, err
	}
	conflict.setPhase("finalize-sequence")
	if _, err = w.tx.Exec(ctx, `SELECT kaname.authority_binding_withdrawal_sequence_finalize_v3()`); err != nil {
		return domain.AccessBinding{}, err
	}
	current.Subjects = stage.binding.Subjects
	if before != nil {
		conflict.setPhase("check-withdrawal-authority")
		native := newLiveAdministrativeChecker(w, p.owner.bundle)
		if err = before(ctx, w, native, current); err != nil {
			return domain.AccessBinding{}, err
		}
	}
	out := current
	conflict.setPhase("apply-withdrawal")
	switch kind {
	case kaname.BindingWithdrawalDelete:
		if err = w.AccessBindingsW().DeleteGuarded(ctx, id); err != nil {
			return domain.AccessBinding{}, err
		}
	case kaname.BindingWithdrawalRevoke:
		revoker := actor
		if revoker == "" {
			revoker = string(current.GrantedByUserID)
		}
		if revoker == "" {
			revoker = "system:revoke"
		}
		out, err = (&abWriter{abReader: abReader{tx: w.tx}}).revokeGuardedAt(ctx, id, domain.UserID(revoker), w.fence.decisionAt)
		if err != nil {
			return domain.AccessBinding{}, err
		}
		out.Subjects = current.Subjects
	case kaname.BindingWithdrawalExpiry:
		at := w.fence.decisionAt
		if current.Status != domain.AccessBindingStatusActive || current.ExpiresAt == nil || current.ExpiresAt.After(at) {
			return current, nil
		}
		tag, e := w.tx.Exec(ctx, `UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=$2,revocation_reason='EXPIRED' WHERE id=$1 AND status='ACTIVE' AND expires_at<=$2`, string(id), at)
		if e != nil {
			return domain.AccessBinding{}, e
		}
		if tag.RowsAffected() != 1 {
			return domain.AccessBinding{}, kaname.ErrAuthorityClassificationChanged
		}
		// Это применение уже подготовленного снятия O(changed rows), не discovery.
		// У expiry прежний контракт удаляет members и ledger; у soft revoke сохраняет.
		if _, err = w.tx.Exec(ctx, `DELETE FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, string(id)); err != nil {
			return domain.AccessBinding{}, err
		}
		if _, err = w.tx.Exec(ctx, `DELETE FROM kaname.access_binding_target_members WHERE binding_id=$1`, string(id)); err != nil {
			return domain.AccessBinding{}, err
		}
		out.Status = domain.AccessBindingStatusRevoked
		out.RevokedAt = &at
		if err = bindingExpiryEvents(ctx, w, current); err != nil {
			return domain.AccessBinding{}, err
		}
	}
	conflict.setPhase("emit-deletes")
	if err = stage.emitDeletes(ctx, w); err != nil {
		return domain.AccessBinding{}, err
	}
	if after != nil {
		conflict.setPhase("record-withdrawal-effects")
		if err = after(ctx, w, current); err != nil {
			return domain.AccessBinding{}, err
		}
	}
	if err = ctx.Err(); err != nil {
		return domain.AccessBinding{}, err
	}
	conflict.setPhase("commit-withdrawal")
	if err = w.Commit(ctx); err != nil {
		return domain.AccessBinding{}, err
	}
	return out, nil
}
func (p *BindingStageParticipant) ExpireStagedBinding(ctx context.Context, id domain.AccessBindingID) error {
	_, err := p.WithdrawBinding(ctx, id, kaname.BindingWithdrawalExpiry, "system:expiry", nil, nil)
	return err
}
func bindingExpiryEvents(ctx context.Context, w kaname.Writer, b domain.AccessBinding) error {
	tenant := ""
	if b.ResourceType == "account" {
		tenant = b.ResourceID
	}
	for _, subject := range b.Subjects {
		if err := w.AccessBindingsW().EmitSubjectChangeEvent(ctx, ab.SubjectChangeEvent{SubjectID: string(subject.ID), SubjectType: string(subject.Type), EventType: "binding_revoke", Op: "binding_delete"}); err != nil {
			return err
		}
		if err := w.AccessBindingsW().EmitAuditEvent(ctx, ab.AuditEvent{EventType: ab.AuditEventTypeRevoked, Actor: "system:expiry", SubjectType: string(subject.Type), SubjectID: string(subject.ID), ResourceType: string(b.ResourceType), ResourceID: b.ResourceID, RoleID: string(b.RoleID), BindingID: string(b.ID), TenantAccountID: tenant}); err != nil {
			return err
		}
	}
	return nil
}

var _ kaname.BindingWithdrawalRunner = (*BindingStageParticipant)(nil)
