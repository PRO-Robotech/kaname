// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package role

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type rolePolicySelection struct {
	configured bool
	factory    kaname.RoleAuthorityWriterFactory
	command    kaname.RoleMutationCommand
}

// RequireRoleMutationAuthority closes Create and Update until startup wires a signed writer.
func (h *Handler) RequireRoleMutationAuthority() *Handler {
	h.create.policy.configured = true
	h.update.policy.configured = true
	return h
}

func (s rolePolicySelection) mutationWriterFactory() kaname.RoleMutationWriterFactory {
	factory, _ := s.factory.(kaname.RoleMutationWriterFactory)
	return factory
}

func (s rolePolicySelection) accessLabelsAvailable() bool {
	type protectedMetadata interface{ SupportsRoleAccessLabels() bool }
	var port any = s.factory
	if s.command != nil {
		port = s.command
	}
	writer, ok := port.(protectedMetadata)
	return ok && writer.SupportsRoleAccessLabels()
}

func (s rolePolicySelection) checkMutationWriter() error {
	if s.configured && s.command == nil && s.mutationWriterFactory() == nil {
		return shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return nil
}

func (u *CreateRoleUseCase) WithRoleAuthorityWriter(f kaname.RoleAuthorityWriterFactory) *CreateRoleUseCase {
	u.policy = rolePolicySelection{configured: true, factory: f}
	return u
}
func (u *UpdateRoleUseCase) WithRoleAuthorityWriter(f kaname.RoleAuthorityWriterFactory) *UpdateRoleUseCase {
	u.policy = rolePolicySelection{configured: true, factory: f}
	return u
}
func (h *Handler) WithRoleAuthorityWriter(f kaname.RoleAuthorityWriterFactory) *Handler {
	h.create.WithRoleAuthorityWriter(f)
	h.update.WithRoleAuthorityWriter(f)
	return h
}

func (u *UpdateRoleUseCase) WithRoleUpdateAuthorityAdmission(a kaname.RoleUpdateAuthorityAdmission) *UpdateRoleUseCase {
	u.admission = a
	return u
}

func (h *Handler) WithRoleUpdateAuthorityAdmission(a kaname.RoleUpdateAuthorityAdmission) *Handler {
	h.update.WithRoleUpdateAuthorityAdmission(a)
	return h
}

func (h *Handler) WithRoleMutationCommand(command kaname.RoleMutationCommand) *Handler {
	selected := rolePolicySelection{configured: true, command: command}
	h.create.policy, h.update.policy = selected, selected
	return h
}

// Локальный внутренний порт: только prepared writer может записать результат
// полного content gate. В общий публичный repository API его не добавляем.
type preparedRoleContentApproval interface {
	RecordRoleContentApproval(context.Context) error
}

// Ветку переноса авторизует фабрика до передачи writer и резерва SQL.
type preparedSelectorMoveApproval interface {
	ConfirmPreparedSelectorMove(context.Context) error
}

var errRoleMutationCleanup = errors.New("role mutation cleanup failed")

// Три полных попытки: фабрика, OLD-authority gate, тело и Commit. Ошибка
// после возврата writer тоже откатывает audit/projection и начинает новый RR.
func roleMutationRetryClass(err error) string {
	var cleanup interface{ PreparedCleanupFailed() bool }
	if errors.Is(err, errRoleMutationCleanup) || (errors.As(err, &cleanup) && cleanup.PreparedCleanupFailed()) {
		return ""
	}
	if errors.Is(err, kaname.ErrAuthorityClassificationChanged) {
		return "authority_classification_changed"
	}
	if errors.Is(err, iamerr.ErrAborted) {
		return "aborted"
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "40001", "40P01", "P1034":
			return pe.Code
		}
	}
	return ""
}

func roleMutationAttempts(ctx context.Context, create bool, attempt func(context.Context) (domain.Role, error)) (domain.Role, error) {
	var err error
	var retryClasses [3]string
	conflict := kaname.RoleMutationConflictFromContext(ctx)
	var conflicts [len(retryClasses)]kaname.RoleMutationConflict
	for n := range retryClasses {
		if err = ctx.Err(); err != nil {
			return domain.Role{}, err
		}
		if conflict != nil {
			*conflict = kaname.RoleMutationConflict{Phase: "open-role-writer"}
		}
		var out domain.Role
		attemptCtx := ctx
		if n > 0 {
			// Only 40001 attempts contribute to conflicts. Never carry the
			// wait across an unrelated failure or into the initial attempt.
			prev := conflicts[n-1]
			switch prev.Phase {
			case "hold-policy", "recheck-policy":
				if prev.Source == "full-policy-population-changed" {
					attemptCtx = kaname.WithRolePopulationRetry(ctx)
				}
			case "hold-binding-epoch", "recheck-binding-epoch":
				if create && prev.Source == "role-binding-stage-changed" && prev.GlobalBindingEpoch {
					attemptCtx = kaname.WithRolePopulationRetry(ctx)
				}
			}
		}
		out, err = attempt(attemptCtx)
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return domain.Role{}, ctx.Err()
		}
		retryClasses[n] = roleMutationRetryClass(err)
		if retryClasses[n] == "" {
			return domain.Role{}, err
		}
		if conflict != nil && retryClasses[n] == "40001" {
			conflicts[n] = *conflict
		}
		if n+1 < len(retryClasses) {
			if waitErr := shared.WaitSerializationRetry(ctx, err, n+1); waitErr != nil {
				return domain.Role{}, waitErr
			}
		}
	}
	fields := []any{"retry_classes", retryClasses}
	if conflict != nil {
		fields = append(fields, "serialization_conflicts", conflicts)
	}
	slog.WarnContext(ctx, "role mutation retry budget exhausted", fields...)
	if retryClasses == [3]string{"40001", "40001", "40001"} {
		// PostgreSQL rolled back each attempt. Use the shared serialization
		// refusal so the terminal Operation can safely direct a new request.
		return domain.Role{}, iamerr.Wrapf(iamerr.ErrAborted, "%s", iamerr.SerializationConflictSyncText)
	}
	return domain.Role{}, iamerr.Wrapf(iamerr.ErrAborted, "Authority changed, retry")
}

type roleMutationBody func(context.Context, Writer, catalog.Source) (domain.Role, error)

func (s rolePolicySelection) run(ctx context.Context, repo Repo, cat catalog.Source, r domain.Role, create, rules bool, body roleMutationBody, reconcilers ...TupleReconciler) (out domain.Role, result error) {
	return s.runPrepared(ctx, repo, cat, r, create, rules, nil, "", nil, body, reconcilers...)
}
func (s rolePolicySelection) runUpdate(ctx context.Context, repo Repo, cat catalog.Source, r domain.Role, rules bool, mask []string, version string,
	moves []domain.AccessLabelSelectorMove, body roleMutationBody, reconcilers ...TupleReconciler) (domain.Role, error) {
	exactMask := append([]string{}, mask...)
	return s.runPrepared(ctx, repo, cat, r, false, rules, &exactMask, version, moves, body, reconcilers...)
}

func (u *UpdateRoleUseCase) requireRulesUpdateAuthority(ctx context.Context, r domain.Role, mask []string, version string, moves []domain.AccessLabelSelectorMove) error {
	if !u.policy.configured {
		return u.requireRulesGrantAuthority(ctx, r.ID)
	}
	// The protected commands bind their decision to a mutation program that
	// reserves journal IDs. Keep those commands on their dedicated worker path.
	if u.admission == nil || len(moves) != 0 || slices.Contains(mask, "access_labels") {
		return nil
	}
	apply, err := roleRulesHaveExplicitApply(r.Rules)
	if err != nil {
		return shared.MapValidationErr(err)
	}
	if apply {
		return nil
	}
	request, err := roleMutationRequest(r, false, true, &mask, version, moves, u.reconciler)
	if err == nil {
		err = u.admission.CheckRoleUpdateAuthority(ctx, request, grantpolicy.Actor(ctx))
	}
	err = mapRolePolicyError(ctx, err)
	if status.Code(err) == codes.PermissionDenied {
		return authzguard.PermissionDenied()
	}
	return err
}

func roleMutationRequest(r domain.Role, create, rules bool, mask *[]string, version string, moves []domain.AccessLabelSelectorMove, reconcilers ...TupleReconciler) (kaname.RoleMutationRequest, error) {
	request := kaname.RoleMutationRequest{Role: r, Create: create, Rules: rules, SelectorMoves: moves}
	if !create {
		if mask == nil {
			return request, iamerr.Wrapf(iamerr.ErrUnavailable, "Role update preparation unavailable")
		}
		request.Update = true
		request.UpdateMask = append([]string{}, (*mask)...)
		request.ExpectedVersion = version
	}
	if !create && rules && len(reconcilers) != 0 && reconcilers[0] != nil {
		var ok bool
		request.Tuples, ok = reconcilers[0].(kaname.RoleTupleBuilder)
		if !ok {
			return request, iamerr.Wrapf(iamerr.ErrUnavailable, "Role tuple preparation unavailable")
		}
	}
	return request, nil
}

func mapRolePolicyError(ctx context.Context, err error) error {
	if errors.Is(err, kaname.ErrSourceReadLimit) {
		err = iamerr.Wrapf(iamerr.ErrUnavailable, "Authority evaluation incomplete")
	}
	return shared.MapRepoErrAt(ctx, err)
}

func (s rolePolicySelection) runPrepared(ctx context.Context, repo Repo, cat catalog.Source, r domain.Role, create, rules bool,
	mask *[]string, version string, moves []domain.AccessLabelSelectorMove, body roleMutationBody,
	reconcilers ...TupleReconciler) (out domain.Role, result error) {
	if len(moves) != 0 && (!s.configured || s.command != nil || create || !rules || mask == nil || version == "") {
		return out, shared.MapRepoErrAt(ctx, iamerr.Wrapf(iamerr.ErrUnavailable, "Prepared selector move unavailable"))
	}
	if !s.configured {
		// Прямой запуск worker также требует подготовленной записи для accessLabels и apply.
		if create || rules {
			required, err := roleRulesRequirePreparedAuthoring(r.Rules)
			if err != nil {
				return out, shared.MapValidationErr(err)
			}
			if required {
				return out, iamerr.Wrapf(iamerr.ErrUnavailable, "Prepared role authoring unavailable")
			}
		}
		return shared.DoWithOperationTx(ctx, repo, func(ctx context.Context, w Writer) (domain.Role, error) {
			attemptCatalog := roleMutationFallback(ctx, w, cat)
			out, err := body(ctx, w, attemptCatalog)
			if err != nil {
				return domain.Role{}, err
			}
			return attachWriterRolePreview(ctx, w, attemptCatalog, out)
		})
	}
	defer func() { result = mapRolePolicyError(ctx, result) }()
	request, err := roleMutationRequest(r, create, rules, mask, version, moves, reconcilers...)
	if err != nil {
		return out, err
	}
	if s.command != nil {
		return s.command.ApplyRoleMutation(ctx, request)
	}
	factory := s.mutationWriterFactory()
	if factory == nil {
		return out, iamerr.Wrapf(iamerr.ErrUnavailable, "Role mutation preparation unavailable")
	}
	actor := grantpolicy.Actor(ctx)
	ctx, conflict := kaname.WithRoleMutationConflict(ctx)
	return roleMutationAttempts(ctx, create, func(ctx context.Context) (out domain.Role, result error) {
		w, err := factory.RoleMutationWriter(ctx, request, actor)
		if err != nil {
			return out, err
		}
		if w == nil {
			return out, iamerr.Wrapf(iamerr.ErrUnavailable, "Role authority writer unavailable")
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if rollback := w.Rollback(cleanup); rollback != nil {
				result = errors.Join(errRoleMutationCleanup, result, rollback)
			}
		}()
		// Фабрика уже удерживает весь mutation footprint и взяла final DB clock.
		// Сама роль и её проекции пока OLD: собственная запись не доказывает право.
		if conflict != nil {
			conflict.Phase = "check-role-authority"
		}
		if len(moves) != 0 {
			approval, ok := w.(preparedSelectorMoveApproval)
			if !ok {
				return out, iamerr.Wrapf(iamerr.ErrUnavailable, "Prepared selector move approval unavailable")
			}
			err = approval.ConfirmPreparedSelectorMove(ctx)
		} else if create || rules {
			err = grantpolicy.RequireRole(ctx, w, actor, r, create)
			// RequireRole должен завершить все страницы и все scopes прежде,
			// чем owner SQL получит подтверждение полного content gate.
			if err == nil {
				approval, ok := w.(preparedRoleContentApproval)
				if !ok || approval == nil {
					return out, iamerr.Wrapf(iamerr.ErrUnavailable, "Role content approval unavailable")
				}
				if conflict != nil {
					conflict.Phase = "record-role-approval"
				}
				err = approval.RecordRoleContentApproval(ctx)
			}
		} else {
			err = grantpolicy.RequireRoleMethod(ctx, w, actor, r, false)
		}
		if err != nil {
			return out, err
		}
		if conflict != nil {
			conflict.Phase = "apply-role"
		}
		attemptCatalog := roleMutationFallback(ctx, w, cat)
		out, err = body(ctx, w, attemptCatalog)
		if err != nil {
			return domain.Role{}, err
		}
		if !create && rules {
			promoter, ok := w.(kaname.RoleCapabilityPromoter)
			if !ok {
				return domain.Role{}, iamerr.Wrapf(iamerr.ErrUnavailable, "Role capability promotion unavailable")
			}
			if err = promoter.PromoteRoleCapabilities(ctx, r.ID); err != nil {
				return domain.Role{}, err
			}
		}
		out, err = attachWriterRolePreview(ctx, w, attemptCatalog, out)
		if err != nil {
			return domain.Role{}, err
		}
		if err = ctx.Err(); err != nil {
			return domain.Role{}, err
		}
		if conflict != nil {
			conflict.Phase = "commit-role"
		}
		if err = shared.RecordOperationEffect(ctx, w); err != nil {
			return domain.Role{}, err
		}
		if err = w.Commit(ctx); err != nil {
			return domain.Role{}, err
		}
		return out, nil
	})
}

// Pin the compatibility catalog once per attempt. Signed writers read their
// catalog through the semantic bundle.
func roleMutationFallback(ctx context.Context, w Writer, cat catalog.Source) catalog.Source {
	if _, ok := w.(kaname.SemanticAuthorityWriter); ok {
		return cat
	}
	return catalog.Fixed{F: authzsnapshot.FactsForRequest(ctx, cat)}
}

// Read the response preview before committing, after all projection writes.
func attachWriterRolePreview(ctx context.Context, w Writer, cat catalog.Source, r domain.Role) (domain.Role, error) {
	facts, err := writerRoleFacts(ctx, w, cat)
	if err != nil {
		return domain.Role{}, err
	}
	roles := []domain.Role{r}
	if _, err = shared.AttachRolePreview(ctx, w, facts, roles); err != nil {
		return domain.Role{}, err
	}
	return roles[0], nil
}

// В active writer projection использует immutable catalog того же bundle;
// горячий внешний cache не участвует в решении и последующей записи.
func writerRoleFacts(ctx context.Context, w Writer, fallback catalog.Source) (*catalog.Facts, error) {
	if semantic, ok := w.(kaname.SemanticAuthorityWriter); ok {
		if err := semantic.SemanticBundle().Validate(); err != nil {
			return nil, err
		}
		var h catalog.Halves
		if err := json.Unmarshal(semantic.SemanticBundle().CanonicalCatalog(), &h); err != nil {
			return nil, err
		}
		return catalog.NewFacts(h)
	}
	return authzsnapshot.FactsForRequest(ctx, fallback), nil
}
