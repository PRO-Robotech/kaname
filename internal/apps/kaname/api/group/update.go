// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package group

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationchange"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

type UpdateGroupInput struct {
	ID           domain.GroupID
	Name         *domain.GroupName
	Description  *domain.Description
	Labels       domain.Labels
	AccessLabels domain.Labels
	UpdateMask   []string
}

var groupMutableFields = map[string]struct{}{
	"name":          {},
	"description":   {},
	"labels":        {},
	"access_labels": {},
}

var groupImmutableFields = map[string]string{
	"account_id": "accountId is immutable after Group.Create",
	"accountId":  "accountId is immutable after Group.Create",
	"id":         "id is immutable after Group.Create",
	"created_at": "createdAt is immutable after Group.Create",
	"createdAt":  "createdAt is immutable after Group.Create",
}

// EnrolledGroupMetadata commits the label patch and its audit/reconcile
// records at the same authorization decision.
type EnrolledGroupMetadata interface {
	UpdateGroupMetadata(context.Context, domain.Subject, domain.Group, []string) (domain.Group, []string, error)
	UpdateGroupMetadataWithChange(context.Context, domain.Subject, domain.Group, []string, kaname.ResourceChange, func(domain.Group) (*anypb.Any, error)) (domain.Group, []string, *anypb.Any, error)
}

func (h *Handler) WithEnrolledGroupMetadata(writer EnrolledGroupMetadata) *Handler {
	h.update.enrolledMetadata = writer
	return h
}

type UpdateGroupUseCase struct {
	enrolledMetadata   EnrolledGroupMetadata
	lifecycleWriter    lifecycleWriterSelection
	accessLabelsWriter kaname.GroupAccessLabelsWriterFactory
	repo               Repo
	opsRepo            operations.Repo
	// Optional post-commit per-object materializer (the SAME port the create-path
	// uses). A LABEL change flips iam-direct selector membership, so the object must
	// be re-materialized; nil-safe, the co-committed reconcile event + periodic sweep
	// remain the backstop.
	reconciler ObjectReconciler
	logger     *slog.Logger
}

func NewUpdateGroupUseCase(r Repo, opsRepo operations.Repo) *UpdateGroupUseCase {
	return &UpdateGroupUseCase{repo: r, opsRepo: opsRepo}
}

// WithObjectReconciler wires the post-commit per-object materializer used on a LABEL
// change (parity with the cross-service RegisterResource re-register path — see
// doUpdate). Optional; nil keeps the queue-only behaviour. The logger is used only to
// report a failed pass (the durable event + sweep still re-converge).
func (u *UpdateGroupUseCase) WithObjectReconciler(r ObjectReconciler, logger *slog.Logger) *UpdateGroupUseCase {
	u.reconciler = r
	u.logger = logger
	return u
}

func (u *UpdateGroupUseCase) hasProtectedMetadataWriter() bool {
	return u != nil && (u.accessLabelsWriter != nil || u.enrolledMetadata != nil)
}

func (u *UpdateGroupUseCase) Execute(ctx context.Context, in UpdateGroupInput) (*operations.Operation, error) {
	if err := shared.ValidateResourceID(string(in.ID), domain.PrefixGroup, "group"); err != nil {
		return nil, err
	}
	// Пустая карта без явной маски сохраняет защищённые метки.
	accessLabels := in.AccessLabels
	if len(accessLabels) == 0 {
		accessLabels = nil
	}
	mask, accessLabels, applyAccessLabels := shared.ResolveAccessLabelsUpdate(in.UpdateMask, accessLabels)
	if applyAccessLabels && !u.hasProtectedMetadataWriter() {
		return nil, iamerr.Wrapf(iamerr.ErrUnavailable, "Protected accessLabels writer unavailable")
	}
	in.UpdateMask = mask
	if err := shared.ValidateUpdateMask(in.UpdateMask, groupMutableFields, groupImmutableFields); err != nil {
		return nil, err
	}

	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	current, err := rd.Groups().Get(ctx, in.ID)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	// Anti-anon floor only. WHO may update this group is decided by the MODEL:
	// the api-gateway Checks `v_update@iam_group:<id>` before iam is dialed. The
	// former in-service owner-equality check against the owning account's
	// owner_user_id voided owner-granted delegation and could never be satisfied
	// by a machine principal — §«Авторизация живёт в МОДЕЛИ, а не в
	// самодельных проверках».
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}

	target := current
	var changed []string
	if in.Name != nil && shared.MaskAllows(in.UpdateMask, "name") && *in.Name != current.Name {
		target.Name = *in.Name
		changed = append(changed, "name")
	}
	if in.Description != nil && shared.MaskAllows(in.UpdateMask, "description") && *in.Description != current.Description {
		target.Description = *in.Description
		changed = append(changed, "description")
	}
	newLabels, applyLabels := shared.ResolveLabelsUpdate(in.UpdateMask, in.Labels)
	if applyLabels && !shared.LabelsEqual(newLabels, current.Labels) {
		target.Labels = newLabels
		changed = append(changed, "labels")
	}
	if applyAccessLabels && !shared.LabelsEqual(accessLabels, current.AccessLabels) {
		target.AccessLabels = accessLabels
		changed = append(changed, "access_labels")
	}
	if err := target.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}

	actor := authzguard.PrincipalUserID(ctx)

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Update group %s", in.ID),
		// account_id from the loaded group (current.AccountID) → account-scoped list (D-8).
		&iamv1.UpdateGroupMetadata{GroupId: string(in.ID), AccountId: string(current.AccountID)},
	)
	if err != nil {
		return nil, err
	}
	worker, change, err := operationchange.AdmitResourceChange(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}
	maskCopy := append([]string{}, in.UpdateMask...)
	// Маска разрешает присланное скалярное поле. Упоминание отсутствующего
	// поля не должно переносить старое значение из Reader в фоновую запись.
	// Маска карты, напротив, допускает очистку даже без значения в теле.
	if len(maskCopy) == 0 {
		maskCopy = []string{"access_labels", "name", "description", "labels"}
	}
	maskCopy = slices.DeleteFunc(maskCopy, func(field string) bool {
		switch field {
		case "name":
			return in.Name == nil
		case "description":
			return in.Description == nil
		case "access_labels":
			return !applyAccessLabels
		case "labels":
			return !applyLabels
		}
		return false
	})
	changedCopy := append([]string{}, changed...)
	principal := operations.PrincipalFromContext(ctx)
	operations.Run(ctx, worker, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = operationchange.ResourceWorker(ctx, worker, principal)
		return u.doUpdate(ctx, target, maskCopy, actor, changedCopy, change)
	})
	return &op, nil
}

// doUpdate applies the mutation in one writer-tx and, when the change can flip
// iam-direct selector membership (a LABEL change), re-materializes the object through
// BOTH feeds — the durable co-committed reconcile event and the in-process pass.
//
// WHY A LABEL CHANGE IS A REVOCATION. iam.group is label-selectable: it is in
// domain.labelSelectableTypes, and the iam-direct scan spec probes kaname.groups with
// `labels @> match_labels` (GIN index, migration 0041). So clearing a label that an
// ARM_LABELS grant matches un-matches the group from that grant — the per-object member
// row and its FGA tuples must GO. Its cross-service twin gets both feeds for free:
// vpc/compute/nlb re-call InternalIAMService.RegisterResource on a label update, and
// RegisterResource runs ReconcileObjectForward in-process — the forward's delete-stale
// guard sees the object already has members, hands it to the FULL ReconcileObject, and
// the stale grant dies there.
//
// WHAT THIS PATH WAS MISSING. Unlike Group.Create — which co-commits a reconcile event
// AND runs the forward post-commit — this update path did NEITHER. With no event there
// is no at-least-once queue behind the revoke at all: it converged only when the 30s
// periodic sweep (KANAME_RECONCILE_SWEEP_INTERVAL_MS) happened to reach the binding.
// And the event alone is not enough either, because it makes revoke latency the DEPTH OF
// THE GLOBAL RECONCILE QUEUE: that queue is strictly FIFO, drained by a single worker at
// ~5 events/s, each event a FULL O(scope) recompute, while the e2e suite produces
// 5-8 events/s — a multi-minute backlog. Measured on the stand for the sibling
// iam.project path: the label-clear event was enqueued at 19:59:18.97 and drained at
// 20:06:49.82 (7m30s); the tuple survived until the 30s sweep reached that binding at
// 20:00:23, 65s after the clear, long past any client budget. Hence both halves: the
// event is the durable backstop, the in-process pass is the accelerator in front of it.
//
// OFF THE done-PATH (ban #9). The in-process pass is scheduled detached: Operation.done
// reports that the group row is durable, never that its tuples converged. The
// co-committed reconcile event and the periodic sweep stay the at-least-once backstop,
// so this changes WHEN the revoke is observed, not WHETHER it happens.
func (u *UpdateGroupUseCase) doUpdate(ctx context.Context, g domain.Group, mask []string, actor string, changed []string, change kaname.ResourceChange) (*anypb.Any, error) {
	var updated domain.Group
	var committedFields []string
	var reply *anypb.Any
	body := func(ctx context.Context, w Writer) error {
		finish, err := holdGroupChange(ctx, w, g, change)
		if err != nil {
			return err
		}
		effective := changed
		if u.accessLabelsWriter != nil {
			effects, ok := w.(kaname.MetadataUpdateEffects)
			if !ok {
				return iamerr.Wrapf(iamerr.ErrUnavailable, "Metadata update effects unavailable")
			}
			effective = slices.Clone(effects.MetadataChangedFields())
		}
		var upd domain.Group
		rows := w.GroupsW()
		if locked, ok := rows.(interface {
			UpdateOrdinaryMetadata(context.Context, domain.Group, []string) (domain.Group, []string, error)
		}); ok && u.accessLabelsWriter == nil {
			upd, effective, err = locked.UpdateOrdinaryMetadata(ctx, g, mask)
		} else if len(mask) == 0 && u.accessLabelsWriter == nil {
			upd, err = w.Groups().Get(ctx, g.ID)
			effective = nil
		} else {
			upd, err = rows.Update(ctx, g, mask)
		}
		if err != nil {
			return err
		}
		if len(effective) != 0 {
			if err := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       auditEventGroupUpdated,
				TenantAccountID: string(upd.AccountID),
				Payload: map[string]any{
					"actor":          actor,
					"resource_type":  "group",
					"resource_id":    string(upd.ID),
					"account_id":     string(upd.AccountID),
					"changed_fields": effective,
				},
			}); err != nil {
				return err
			}
			if labelsChanged(effective) {
				if err := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.group", string(upd.ID)); err != nil {
					return err
				}
			}
		}
		result, err := marshalGroup(upd)
		if err != nil {
			return err
		}
		if err := finish(ctx, result); err != nil {
			return err
		}
		updated, committedFields, reply = upd, effective, result
		return nil
	}

	var err error
	if u.accessLabelsWriter != nil {
		err = shared.ExecuteConfiguredPreparedWrite(ctx, u.accessLabelsWriter, func(ctx context.Context) (kaname.Writer, error) {
			return u.accessLabelsWriter.GroupAccessLabelsWriter(ctx, g, mask, grantpolicy.Actor(ctx))
		}, body)
		err = shared.MapRepoErrAt(ctx, err)
	} else if u.enrolledMetadata != nil && labelsChanged(mask) {
		updated, committedFields, reply, err = u.enrolledMetadata.UpdateGroupMetadataWithChange(ctx, grantpolicy.Actor(ctx), g, mask, change, marshalGroup)
		err = shared.MapRepoErrAt(ctx, err)
	} else {
		err = u.lifecycleWriter.run(ctx, u.repo, kaname.GroupUpdate, g, body)
	}
	if err != nil {
		return nil, err
	}
	// Accelerator half. Re-materialize this ONE object now instead of waiting out the
	// FIFO reconcile queue (see the doc above). ReconcileObjectForward is the same entry
	// point the cross-service register path uses: its delete-stale guard finds the
	// existing members and delegates to the FULL ReconcileObject, which is what actually
	// revokes a now-unmatched grant. Detached (GoPostCommit) — never gates Operation.done.
	if labelsChanged(committedFields) && u.reconciler != nil {
		id := string(updated.ID)
		shared.GoPostCommit(ctx, u.logger, "group label re-materialization", func(ctx context.Context) {
			if rerr := u.reconciler.ReconcileObjectForward(ctx, "iam.group", id); rerr != nil && u.logger != nil {
				u.logger.Error("group update: label re-materialization failed (reconcile event + sweep will retry)",
					"group_id", id, "err", rerr)
			}
		})
	}
	return reply, nil
}

func holdGroupChange(ctx context.Context, w Writer, g domain.Group, change kaname.ResourceChange) (kaname.FinishResourceChange, error) {
	if change == nil {
		return func(context.Context, *anypb.Any) error { return nil }, nil
	}
	return change(ctx, w, domain.ResourceRef{Type: "iam.group", ID: string(g.ID)}, g.AccountID)
}

// Обе карты меток влияют на состав выдач по селекторам.
func labelsChanged(changed []string) bool {
	return slices.Contains(changed, "labels") || slices.Contains(changed, "access_labels")
}
