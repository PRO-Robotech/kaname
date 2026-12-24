// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package kaname

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	person "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
)

// Intent не несёт разрешения, режима протокола или готового proof.
type InviteDecisionIntent struct {
	// Operation identifies the admission whose locks must precede the
	// decision clock. It supplies neither an actor nor a permission.
	Operation       MembershipChange
	Actor           domain.Subject
	CandidateUserID domain.UserID
	AccountID       domain.AccountID
	Email           domain.Email
	ProjectID       domain.ProjectID
	RoleID          domain.RoleID
	BindingID       domain.AccessBindingID
	InvitedBy       domain.UserID
	GrantedBy       domain.UserID
	InviteTTL       time.Duration

	// AllowMembershipAtExistingDeadline lets a role-free invite to a secondary
	// account add or replay a PENDING pair within the recipient's live deadline.
	AllowMembershipAtExistingDeadline bool
}

// PreparedInvite создаёт только runner после protected reread своей попытки.
type PreparedInvite interface {
	RecipientID() domain.UserID
	Binding() domain.AccessBinding
	DecisionAt() time.Time
}

// Чтение результата и сопутствующие записи приглашения.
type InviteMutationEffects interface {
	Users() person.ReaderIface
	AccessBindingsW() ab.WriterIface
	EmitReconcileEvent(context.Context, string, string, string) error
	EmitFGARelationWrite(context.Context, []outboxtypes.RelationTuple) error
	EmitInviteMail(context.Context, outboxtypes.InviteMailIntent) (bool, error)
}

// Порт тела позволяет завести только личность и членство подготовленного
// приглашения. Остальные операции записи личности остаются у владельца транзакции.
type InviteMutationWriter interface {
	InviteMutationEffects
	InsertPendingInvitee(context.Context, domain.User) (domain.User, bool, error)
}
type InviteDecisionRunner interface {
	RunInviteDecision(context.Context, InviteDecisionIntent, func(context.Context, InviteMutationWriter, PreparedInvite) error) error
}
