// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"errors"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"google.golang.org/protobuf/types/known/anypb"
)

// kaname#1034: явное active-mode wiring; nil сохраняет прежнюю дверь. Ошибка
// установленного runner никогда не переходит в legacy fallback.
func (u *CreateAccessBindingUseCase) WithBindingDecisions(p kaname.BindingDecisionRunner) *CreateAccessBindingUseCase {
	u.decisions = p
	return u
}
func (u *UpdateAccessBindingUseCase) WithBindingDecisions(p kaname.BindingDecisionRunner) *UpdateAccessBindingUseCase {
	u.decisions = p
	return u
}

// WithBindingDecisions подключает оба уже созданных use-case; режим выбирает
// композиционный корень отдельно от ordinary participant и только явно.
func (h *Handler) WithBindingDecisions(p kaname.BindingDecisionRunner) *Handler {
	h.WithBindingCreateDecisions(p)
	h.update.WithBindingDecisions(p)
	return h
}

// WithBindingCreateDecisions installs the signed Create path for Gen1.
func (h *Handler) WithBindingCreateDecisions(p kaname.BindingDecisionRunner) {
	h.create.WithBindingDecisions(p)
}

func (h *Handler) WithEnrolledBindingMetadata(writer EnrolledBindingMetadata) {
	h.update.WithEnrolledBindingMetadata(writer)
}

// ProtectedBindingCreation is the closed signed command provided by the Gen1 seat.
type ProtectedBindingCreation interface {
	CheckProtectedBindingCreation(context.Context, domain.Subject, domain.AccessBinding,
		func(domain.AccessBinding, domain.Role) []ab.RelationTuple) error
	CreateProtectedBinding(context.Context, domain.Subject, domain.AccessBinding,
		func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
		func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error) (domain.AccessBinding, domain.Role, error)
}

func (u *CreateAccessBindingUseCase) WithEnrolledBindingCreation(writer ProtectedBindingCreation) *CreateAccessBindingUseCase {
	u.enrolled = writer
	return u
}

func (h *Handler) WithEnrolledBindingCreation(writer ProtectedBindingCreation) {
	h.create.WithEnrolledBindingCreation(writer)
}

func (u *CreateAccessBindingUseCase) doEnrolledCreate(ctx context.Context, b domain.AccessBinding) (*anypb.Any, error) {
	actor, err := bindingDecisionActor(ctx)
	if err != nil {
		return nil, err
	}
	created, role, err := u.enrolled.CreateProtectedBinding(ctx, actor, b, buildSubjectsDecisionTuples,
		func(ctx context.Context, r kaname.Reader, role domain.Role, binding domain.AccessBinding) error {
			return u.validateStructuralGatesIn(ctx, r, role, binding)
		})
	if err != nil {
		return nil, bindingDecisionError(err)
	}
	u.afterCreatedBinding(ctx, bindingCreationResult{binding: created, role: role})
	return marshalAB(created)
}

func bindingDecisionActor(ctx context.Context) (domain.Subject, error) {
	s, ok := authzguard.PrincipalSubject(ctx)
	if !ok {
		return domain.Subject{}, authzguard.PermissionDenied()
	}
	typ, id, ok := strings.Cut(s, ":")
	if !ok {
		return domain.Subject{}, authzguard.PermissionDenied()
	}
	return domain.Subject{Type: domain.SubjectType(typ), ID: domain.SubjectID(id)}, nil
}

// bindingCreateWriteConflict asks the worker to retry without carrying backend
// text. The sanitized public status is retained in case the budget is exhausted.
type bindingCreateWriteConflict struct{ public error }

func (e bindingCreateWriteConflict) Error() string        { return "access binding write conflict" }
func (e bindingCreateWriteConflict) Is(target error) bool { return target == iamerr.ErrAborted }

func bindingDecisionError(err error) error {
	if shared.OperationCleanupFailed(err) {
		return shared.MapRepoErr(err)
	}
	// Отказ не раскрывает путь решения: публичный контракт одинаков для
	// отсутствующего источника и недостаточной authority (приёмка kaname#1034).
	if errors.Is(err, iamerr.ErrNotFound) || errors.Is(err, iamerr.ErrPermissionDenied) || isPermissionDenied(err) {
		return authzguard.PermissionDenied()
	}
	var conflict bindingCreateWriteConflict
	if errors.As(err, &conflict) {
		return conflict.public
	}
	return shared.MapRepoErr(err)
}
func (u *CreateAccessBindingUseCase) checkBindingDecision(ctx context.Context, b domain.AccessBinding) (domain.GrantDelegationID, error) {
	actor, err := bindingDecisionActor(ctx)
	if err != nil {
		return "", err
	}
	checker, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
	if !ok {
		return "", authzguard.PermissionDenied()
	}
	err = checker.RunBindingAuthorizationDecision(ctx, actor, b, true, false, buildSubjectsDecisionTuples, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
		return createGrantPolicy.Direct.Admission.Require(ctx, w, actor, current, r)
	})
	if err == nil {
		return "", nil
	}
	// Только отказ в праве; ошибка backend/admission/budget не превращается в D5.
	if len(b.AccessLabels) != 0 || (!errors.Is(err, iamerr.ErrPermissionDenied) && !isPermissionDenied(err)) {
		return "", bindingDecisionError(err)
	}
	runner, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
	if !ok || u.delegated == nil {
		return "", bindingDecisionError(err)
	}
	var captured domain.GrantDelegationID
	err = runner.RunBindingAuthorizationDecision(ctx, actor, b, true, true, buildSubjectsDecisionTuples, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
		if err := createGrantPolicy.Delegated.Admission.Require(ctx, w, actor, current, r); err != nil {
			return err
		}
		captured = current.DelegationID
		return nil
	})
	if err != nil {
		return "", bindingDecisionError(err)
	}
	return captured, nil
}
func buildSubjectsDecisionTuples(b domain.AccessBinding, r domain.Role) []ab.RelationTuple {
	return buildSubjectsBindingTuples(b, b.Subjects, r)
}
func (u *CreateAccessBindingUseCase) doCreateDecision(ctx context.Context, b domain.AccessBinding, auditActor string) (*anypb.Any, error) {
	actor, err := bindingDecisionActor(ctx)
	if err != nil {
		return nil, err
	}
	var created bindingCreationResult
	apply := func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
		if b.DelegationID != "" {
			if current.DelegationID != b.DelegationID || u.delegated == nil {
				return authzguard.PermissionDenied()
			}
			if err := createGrantPolicy.Delegated.Write.Require(ctx, w, actor, current, r); err != nil {
				return err
			}
		} else {
			if current.DelegationID != "" {
				return authzguard.PermissionDenied()
			}
			if err := createGrantPolicy.Direct.Write.Require(ctx, w, actor, current, r); err != nil {
				return err
			}
		}
		// kaname#1034: LRO/fence wait не разрешает вставить уже истёкшую выдачу.
		if current.ExpiresAt != nil && !current.ExpiresAt.After(w.AuthorityFence().DecisionAt()) {
			return shared.InvalidArg("expires_at", "binding expired before the decision")
		}
		if err := u.validateStructuralGatesIn(ctx, w, r, current); err != nil {
			return err
		}
		var err error
		created, err = u.writeCreatedBinding(ctx, w, current, auditActor, true)
		return err
	}
	if b.DelegationID != "" {
		runner, ok := u.decisions.(kaname.DelegatedBindingDecisionRunner)
		if !ok {
			return nil, authzguard.PermissionDenied()
		}
		err = runner.RunDelegatedBindingDecision(ctx, actor, b, buildSubjectsDecisionTuples, apply)
	} else {
		err = u.decisions.RunBindingDecision(ctx, actor, b, true, buildSubjectsDecisionTuples, apply)
	}
	if err != nil {
		return nil, bindingDecisionError(err)
	}
	u.afterCreatedBinding(ctx, created)
	return marshalAB(created.binding)
}
func (u *UpdateAccessBindingUseCase) checkUpdateDecision(ctx context.Context, b domain.AccessBinding) error {
	actor, err := bindingDecisionActor(ctx)
	if err != nil {
		return err
	}
	checker, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
	if !ok {
		return authzguard.PermissionDenied()
	}
	err = checker.RunBindingAuthorizationDecision(ctx, actor, b, false, false, nil, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, _ domain.Role) error {
		return grantpolicy.RequireScopeAdministration(ctx, w, actor, domain.ScopeAnchor{Type: string(current.ResourceType), ID: current.ResourceID})
	})
	return bindingDecisionError(err)
}
func (u *UpdateAccessBindingUseCase) updateDecision(ctx context.Context, request kaname.BindingMetadataDecision) (bindingMetadataUpdate, error) {
	actor, err := bindingDecisionActor(ctx)
	if err != nil {
		return bindingMetadataUpdate{}, err
	}
	var updated bindingMetadataUpdate
	runner, ok := u.decisions.(kaname.BindingMetadataDecisionRunner)
	if !ok {
		return bindingMetadataUpdate{}, authzguard.PermissionDenied()
	}
	err = runner.RunBindingMetadataDecision(ctx, actor, request, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, _ domain.Role) error {
		if err := grantpolicy.RequireScopeAdministration(ctx, w, actor, domain.ScopeAnchor{Type: string(current.ResourceType), ID: current.ResourceID}); err != nil {
			return err
		}
		var err error
		updated, err = u.writeBindingMetadata(ctx, w, current, request)
		return err
	})
	return updated, bindingDecisionError(err)
}
