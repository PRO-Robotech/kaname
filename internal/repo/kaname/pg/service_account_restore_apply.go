// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
)

// The optional source ports are scoped to the finalized decision of the selected command.
type serviceAccountRestoreApplyReader struct {
	*semanticAuthorityWriteTx
	plan   *policyPlan
	target domain.Subject
	query  string
}

func newServiceAccountRestoreApplyReader(w *semanticAuthorityWriteTx, plan *policyPlan, restore *serviceAccountRestoreSnapshot, query string) kaname.SemanticAuthorityWriter {
	if plan != nil && plan.native != nil && restore != nil {
		actor := subjectPolicyKey(plan.request.actor)
		for q := range plan.native.questions {
			if q.subject == actor && q.objectType == grantcapability.AccessLabelObjectType && q.relation == grantcapability.ApplyAccessLabelRelation {
				return &serviceAccountRestoreApplyReader{semanticAuthorityWriteTx: w, plan: plan, target: restore.target, query: query}
			}
		}
	}
	return w
}

func (w *serviceAccountRestoreApplyReader) canReadAccessLabelSource() bool {
	return w != nil && w.semanticAuthorityWriteTx != nil && w.authorityWriteTx != nil &&
		w.writeTx != nil && w.tx != nil && !w.closed && w.bundle != nil && !w.fence.decisionAt.IsZero() &&
		w.plan != nil && w.plan.request.kind == kaname.AuthorityResource &&
		w.plan.request.serviceRestore != nil && w.plan.request.serviceRestore.target == w.target &&
		w.policyGuards[subjectPolicyKey(w.target)] && w.plan.native != nil && w.nativeRead != nil &&
		w.nativeRead.boundary == w.plan.native && w.plan.nativeBudget != nil &&
		w.producerBudget == w.plan.nativeBudget && w.nativeRead.budget == w.plan.nativeBudget
}

func (w *serviceAccountRestoreApplyReader) accessLabelBindingTransaction() *authorityWriteTx {
	return w.authorityWriteTx
}

func (w *serviceAccountRestoreApplyReader) accessLabelBindingPlan() *policyPlan { return w.plan }

func (w *serviceAccountRestoreApplyReader) AccessLabelBindingSourcesEnabled() bool {
	return w.canReadAccessLabelSource()
}

func (w *serviceAccountRestoreApplyReader) CaptureAccessLabelBindingSource(ctx context.Context, actor domain.Subject, at time.Time, wanted domain.AccessBinding, version int) (kaname.CapturedAccessLabelBindingSource, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return nil, kaname.SourceReadCost{}, err
	}
	if !w.canReadAccessLabelSource() || actor == w.target {
		return nil, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return captureAccessLabelBindingSource(ctx, w, actor, at, wanted, version)
}

func (w *serviceAccountRestoreApplyReader) RoleProjectionCheckpointSource(ctx context.Context, id domain.RoleID) (kaname.RoleProjectionSourceSnapshot, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, err
	}
	if !w.canReadAccessLabelSource() || !w.policyGuards["role:"+string(id)] {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return readAccessLabelRoleProjectionSource(ctx, w.semanticAuthorityWriteTx, id)
}

const heldRestoreApplyCoordinates = `
 $1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,$7::timestamptz,
 $8::text,$9::text,$10::text,$11::text,$12::text,$13::text,$14::text,$15::text,$16::text,$17::integer,$18::integer`

const heldRestoreApplyArgs = "(" + heldRestoreApplyCoordinates + ")"

const serviceAccountRestoreApplySQL = "SELECT kaname.authority_sa_state_restore_apply_source_v1" + heldRestoreApplyArgs
const saKeyIssueApplySQL = "SELECT kaname.authority_sa_key_issue_apply_source_v1" + heldRestoreApplyArgs

func (w *serviceAccountRestoreApplyReader) CheckAccessLabelSource(ctx context.Context, actor domain.Subject, at time.Time, c kaname.AccessLabelSourceCandidate) (bool, kaname.SourceReadCost, error) {
	if w == nil {
		return false, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	ok, cost, err := checkHeldRestoreApplySource(ctx, w, w.target, w.query, actor, at, c)
	if err == nil && ok && w.query == serviceAccountRestoreApplySQL {
		w.commandWindow.confirm(c.Binding.ExpiresAt)
	}
	return ok, cost, err
}

func checkHeldRestoreApplySource(ctx context.Context, owner accessLabelBindingSnapshotOwner, target domain.Subject, query string,
	actor domain.Subject, at time.Time, c kaname.AccessLabelSourceCandidate, wanted ...any,
) (bool, kaname.SourceReadCost, error) {
	zero := kaname.SourceReadCost{}
	if err := ctx.Err(); err != nil {
		return false, zero, err
	}
	if !owner.canReadAccessLabelSource() {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	w, plan := owner.accessLabelBindingTransaction(), owner.accessLabelBindingPlan()
	if actor != plan.request.actor || actor == target || !at.Equal(w.fence.decisionAt) ||
		!w.policyGuards[subjectPolicyKey(actor)] || !w.policyGuards["role:"+string(c.RoleID)] ||
		(c.Recipient != actor && (c.Recipient.Type != domain.SubjectTypeGroup || !w.policyGuards[subjectPolicyKey(c.Recipient)])) {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	bundle := owner.SemanticBundle()
	ref, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityApplyAccessLabel, Anchor: c.Scope, DefinitionID: c.DefinitionID})
	if err != nil {
		return false, zero, err
	}
	if err = w.nativeRead.boundary.requireQuestion(bundle, subjectPolicyKey(actor), ref.Relation, ref.Object()); err != nil {
		return false, zero, err
	}
	receipt, ok := c.BindingSnapshot.(*capturedAccessLabelBindingSource)
	if !ok || c.Binding.ID != c.BindingID || c.Binding.RoleID != c.RoleID || c.RoleSnapshot.RoleID != c.RoleID ||
		c.RoleSnapshot.Checkpoint != c.Checkpoint || c.Binding.ResourceID != c.Scope.ID ||
		string(c.Binding.ResourceType) != c.Scope.Type || !slices.Contains(c.Binding.Subjects, c.Recipient) ||
		c.Provenance.SourceID != string(c.BindingID) || c.Provenance.RoleID != c.RoleID ||
		c.Provenance.Primitive != "explicit_meta" || c.Provenance.AuthoredRuleFP != c.Provenance.ProjectedRuleFP ||
		!accessLabelSourceDigest(c.Provenance.AuthoredRuleFP) || c.Checkpoint.ModelID != bundle.Identity().ModelID ||
		c.Checkpoint.ProjectorVersion != bundle.Identity().ProjectorVersion {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	if err = receipt.Validate(owner, actor, at, c.Binding, 1); err != nil {
		return false, zero, err
	}
	binding := receipt.Snapshot()
	role := c.RoleSnapshot
	if !accessLabelSourceStamp(binding.RowXmin, binding.RowCTID) || !accessLabelSourceStamp(role.RowXmin, role.RowCTID) {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	rows, reads := plan.nativeBudget.RemainingRows(), plan.nativeBudget.RemainingReads()
	if rows < kaname.AccessLabelSourceMinimumRows || reads < kaname.AccessLabelSourceReads {
		return false, zero, kaname.ErrSourceReadLimit
	}
	var result struct {
		Allowed *bool `json:"allowed"`
		Rows    int   `json:"rows"`
		Reads   int   `json:"reads"`
	}
	args := []any{string(target.ID), string(actor.Type), string(actor.ID),
		c.Scope.Type, c.Scope.ID, string(c.DefinitionID), at,
		string(c.BindingID), string(c.Recipient.Type), string(c.Recipient.ID), c.Provenance.AuthoredRuleFP,
		string(c.RoleID), binding.RowXmin, binding.RowCTID, role.RowXmin, role.RowCTID, rows, reads}
	err = w.tx.QueryRow(ctx, query, append(args, wanted...)...).Scan(&result)
	cost := kaname.SourceReadCost{Rows: rows, Reads: reads}
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "54000" {
			return false, cost, errors.Join(kaname.ErrSourceReadLimit, err)
		}
		return false, cost, errors.Join(kaname.ErrSourceUnconfirmed, err)
	}
	if result.Allowed == nil || result.Rows < kaname.AccessLabelSourceMinimumRows || result.Rows > rows ||
		result.Reads != kaname.AccessLabelSourceReads {
		return false, cost, kaname.ErrCanonicalSourceInvalid
	}
	return *result.Allowed, kaname.SourceReadCost{Rows: result.Rows, Reads: result.Reads}, ctx.Err()
}

var _ kaname.RoleProjectionSourceReader = (*serviceAccountRestoreApplyReader)(nil)
var _ kaname.AccessLabelBindingSourceReader = (*serviceAccountRestoreApplyReader)(nil)
var _ kaname.AccessLabelSourceReader = (*serviceAccountRestoreApplyReader)(nil)
