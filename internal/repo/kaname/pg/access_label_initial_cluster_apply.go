// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
)

// InitialClusterAccessLabelApply names one revision of a cluster iam.account
// definition and the human selected by the installation owner.
type InitialClusterAccessLabelApply struct {
	Recipient        domain.UserID
	DefinitionID     domain.AccessLabelDefinitionID
	ExpectedRevision int64
}

// IssueInitialClusterAccessLabelApply installs one exact Apply grant through the migration owner in FULL.
func (r *Repository) IssueInitialClusterAccessLabelApply(ctx context.Context, in InitialClusterAccessLabelApply, expected *granteffect.Bundle) (InitialAccessLabelApplyResult, error) {
	return r.issueInitialClusterAccessLabelApply(ctx, in, expected, 0, "", false)
}

// IssueInitialPublishedClusterAccessLabelApply pins the live publication throughout FULL issuance.
func (r *Repository) IssueInitialPublishedClusterAccessLabelApply(ctx context.Context, in InitialClusterAccessLabelApply, publication PublicationAuthorityBundle) (InitialAccessLabelApplyResult, error) {
	if publication.Revision <= 0 || publication.Bundle == nil ||
		publication.CatalogID != publication.Bundle.Identity().CatalogID {
		return InitialAccessLabelApplyResult{}, kaname.ErrSemanticIdentityUnavailable
	}
	return r.issueInitialClusterAccessLabelApply(ctx, in, publication.Bundle, publication.Revision, publication.Digest, false)
}

// IssueInitialStagedClusterAccessLabelApply installs one exact Apply grant through the migration owner in Gen1.
func (r *Repository) IssueInitialStagedClusterAccessLabelApply(ctx context.Context, in InitialClusterAccessLabelApply, expected *granteffect.Bundle) (InitialAccessLabelApplyResult, error) {
	return r.issueInitialClusterAccessLabelApply(ctx, in, expected, 0, "", true)
}

func (r *Repository) issueInitialClusterAccessLabelApply(ctx context.Context, in InitialClusterAccessLabelApply, expected *granteffect.Bundle, revision int64, digest string, staged bool) (InitialAccessLabelApplyResult, error) {
	subject := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(in.Recipient)}
	if err := subject.Validate(); err != nil {
		return InitialAccessLabelApplyResult{}, err
	}
	if string(in.Recipient) != strings.TrimSpace(string(in.Recipient)) || in.Recipient == "*" {
		return InitialAccessLabelApplyResult{}, errors.New("нужен точный идентификатор пользователя")
	}
	if err := in.DefinitionID.Validate(); err != nil {
		return InitialAccessLabelApplyResult{}, err
	}
	if in.ExpectedRevision <= 0 {
		return InitialAccessLabelApplyResult{}, errors.New("нужна положительная ожидаемая редакция определения")
	}
	if r == nil || r.master == nil || expected == nil {
		return InitialAccessLabelApplyResult{}, kaname.ErrSemanticIdentityUnavailable
	}
	if err := expected.Validate(); err != nil {
		return InitialAccessLabelApplyResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, authorityLifecycleDeadline)
	defer cancel()
	if _, err := r.master.Exec(ctx, `SELECT kaname.authority_protocol_require_owner()`); err != nil {
		return InitialAccessLabelApplyResult{}, err
	}

	candidate := newInitialAccessLabelApplyCandidate()
	var result InitialAccessLabelApplyResult
	issue := func(ctx context.Context, tx pgx.Tx) error {
		var err error
		result, err = issueInitialClusterAccessLabelApplyTx(ctx, tx, in, subject, candidate)
		return err
	}
	var err error
	if staged {
		err = r.runInitialStagedAccessLabelApply(ctx, expected, issue)
	} else {
		err = r.runInitialFullAccessLabelApply(ctx, expected, revision, digest, issue)
	}
	if err != nil {
		return InitialAccessLabelApplyResult{}, err
	}
	return result, nil
}

func issueInitialClusterAccessLabelApplyTx(ctx context.Context, tx pgx.Tx, in InitialClusterAccessLabelApply, subject domain.Subject, candidate InitialAccessLabelApplyResult) (InitialAccessLabelApplyResult, error) {
	var operator string
	if err := tx.QueryRow(ctx, `SELECT current_user::text FROM kaname._authority_initial_cluster_apply_target_v1($1::uuid,$2,$3)`,
		in.DefinitionID, in.ExpectedRevision, in.Recipient).Scan(&operator); err != nil {
		return InitialAccessLabelApplyResult{}, err
	}

	var existing InitialAccessLabelApplyResult
	var priorRecipient domain.UserID
	var priorRevision int64
	err := tx.QueryRow(ctx, `SELECT role_id,binding_id,recipient_user_id,definition_revision
FROM ONLY kaname.authority_initial_cluster_apply_issuance WHERE definition_id=$1::uuid`, in.DefinitionID).
		Scan(&existing.RoleID, &existing.BindingID, &priorRecipient, &priorRevision)
	if err == nil {
		if priorRecipient != in.Recipient || priorRevision != in.ExpectedRevision {
			return InitialAccessLabelApplyResult{}, errors.New("первая выдача уже записана для другого получателя или редакции")
		}
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return InitialAccessLabelApplyResult{}, err
	}

	writer := &writeTx{readTx: readTx{tx: tx}}
	if err = writeInitialClusterAccessLabelRole(ctx, writer, in, candidate.RoleID, operator); err != nil {
		return InitialAccessLabelApplyResult{}, fmt.Errorf("роль первой кластерной выдачи: %w", err)
	}
	binding := domain.AccessBinding{
		ID: candidate.BindingID, RoleID: candidate.RoleID,
		SubjectID: subject.ID, SubjectType: subject.Type, Subjects: []domain.Subject{subject},
		ResourceType: "cluster", ResourceID: domain.ClusterSingletonID, Scope: domain.ScopeCluster,
		Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
	}
	if err = writeInitialAccessLabelSourceBinding(ctx, writer, "", binding, operator); err != nil {
		return InitialAccessLabelApplyResult{}, fmt.Errorf("привязка первой кластерной выдачи: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO kaname.authority_initial_cluster_apply_issuance
(definition_id,definition_revision,recipient_user_id,role_id,binding_id,issued_at)
VALUES ($1::uuid,$2,$3,$4,$5,clock_timestamp())`,
		in.DefinitionID, in.ExpectedRevision, in.Recipient, candidate.RoleID, candidate.BindingID)
	return candidate, err
}

func writeInitialClusterAccessLabelRole(ctx context.Context, w *writeTx, in InitialClusterAccessLabelApply, roleID domain.RoleID, operator string) error {
	name := "access-label-apply-" + string(in.DefinitionID)
	rules := initialAccessLabelApplyRules(in.DefinitionID)
	encoded, err := rulesToJSON(rules)
	if err != nil {
		return err
	}
	if _, err = w.tx.Exec(ctx, `INSERT INTO kaname.roles(id,cluster_id,name,description,permissions,rules,created_at,updated_at)
VALUES ($1,$2,$3,'Изначальное право применять одну защищённую метку аккаунта','[]'::jsonb,$4::jsonb,transaction_timestamp(),transaction_timestamp())`,
		roleID, domain.ClusterSingletonID, name, encoded); err != nil {
		return err
	}
	if err = w.RolesW().ReplaceRuleRefs(ctx, roleID, domain.RuleRefsOf(rules)); err != nil {
		return err
	}
	if _, err = w.tx.Exec(ctx, `SELECT kaname._authority_initial_cluster_apply_project_v1($1::uuid,$2,$3,$4)`,
		in.DefinitionID, in.ExpectedRevision, in.Recipient, roleID); err != nil {
		return err
	}
	if err = w.EmitAuditEvent(ctx, service.AuditEvent{
		EventType: "iam.role.created",
		Payload: map[string]any{
			"actor": operator, "resource_type": "role", "resource_id": string(roleID),
			"cluster_id": domain.ClusterSingletonID, "name": name, "source": "initial_access_label_apply",
		},
	}); err != nil {
		return err
	}
	return w.EmitReconcileEvent(ctx, "mirror.upsert", "iam.role", string(roleID))
}
