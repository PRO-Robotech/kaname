// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

// RoleTupleBuilder — чистый штатный построитель уровня выдачи. Он не читает
// authority и не получает Writer; все субъекты принадлежат одному RR снимку.
type RoleTupleBuilder interface {
	BuildRoleTuples(domain.AccessBinding, []domain.Subject, domain.Role) []ab.RelationTuple
}

// RoleMutationRequest описывает реальное тело операции до первого решения.
// Rules=false не запускает fanout или promotion при правке метаданных.
type RoleMutationRequest struct {
	Role   domain.Role
	Create bool
	Rules  bool
	Tuples RoleTupleBuilder
	// Update отличает точный пустой update_mask от отсутствующего запроса.
	Update          bool
	UpdateMask      []string
	ExpectedVersion string
	// SelectorMoves указывает позиции в прочитанной версии. Предложенные
	// правила и эффекты определяет writer из удержанного исходного образа.
	SelectorMoves []domain.AccessLabelSelectorMove
}

// WritesAccessLabels identifies the protected map on the role's own row.
func (r RoleMutationRequest) WritesAccessLabels() bool {
	return (r.Create && len(r.Role.AccessLabels) != 0) || (r.Update && slices.Contains(r.UpdateMask, "access_labels"))
}

type RoleMutationWriterFactory interface {
	RoleMutationWriter(context.Context, RoleMutationRequest, domain.Subject) (SemanticAuthorityWriter, error)
}

// RoleMutationConflict holds retry metadata for a prepared mutation attempt.
// Only fixed phase and source labels are serialized.
type RoleMutationConflict struct {
	Phase  string `json:"phase,omitempty"`
	Source string `json:"source,omitempty"`
	// GlobalBindingEpoch records the scope of a stale binding token for the retry.
	GlobalBindingEpoch bool `json:"-"`
}

type roleMutationConflictKey struct{}

type rolePopulationRetryKey struct{}

// WithRolePopulationRetry marks just the next attempt after a stale global policy population or binding epoch.
func WithRolePopulationRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, rolePopulationRetryKey{}, true)
}

func RolePopulationRetry(ctx context.Context) bool {
	return ctx.Value(rolePopulationRetryKey{}) == true
}

func WithRoleMutationConflict(ctx context.Context) (context.Context, *RoleMutationConflict) {
	conflict := new(RoleMutationConflict)
	return context.WithValue(ctx, roleMutationConflictKey{}, conflict), conflict
}

func RoleMutationConflictFromContext(ctx context.Context) *RoleMutationConflict {
	conflict, _ := ctx.Value(roleMutationConflictKey{}).(*RoleMutationConflict)
	return conflict
}

// RoleMutationCommand authorizes and commits one finite custom-role mutation.
// It takes its actor from the authenticated context and returns only the committed role.
type RoleMutationCommand interface {
	ApplyRoleMutation(context.Context, RoleMutationRequest) (domain.Role, error)
}

// PreparedRoleTupleWriter применяет только сохранённый OLD/NEW diff той роли,
// которая подготовлена фабрикой. Повторное применение запрещено.
type PreparedRoleTupleWriter interface {
	ApplyPreparedRoleTuples(context.Context, domain.RoleID) error
}
