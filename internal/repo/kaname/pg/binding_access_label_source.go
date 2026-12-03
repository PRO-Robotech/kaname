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

// The source port belongs to a single finalized AccessBinding.Create attempt.
type preparedBindingAccessLabelReader struct {
	*semanticAuthorityWriteTx
	plan           *policyPlan
	recordReceipts bool
	bindingID      domain.AccessBindingID
	scope          domain.ScopeAnchor
	definitions    map[domain.AccessLabelDefinitionID]bool
}

func newBindingCallbackWriter(w *semanticAuthorityWriteTx, plan *policyPlan, binding domain.AccessBinding, role domain.Role, create, recordReceipts bool) (kaname.SemanticAuthorityWriter, error) {
	if !create || plan.native == nil {
		return w, nil
	}
	_, caps, err := domain.SplitGrantCapabilityRules(role.Rules)
	if err != nil {
		return nil, err
	}
	var definitions map[domain.AccessLabelDefinitionID]bool
	for _, cap := range caps {
		if cap.Kind == domain.GrantCapabilityApplyAccessLabel {
			if definitions == nil {
				definitions = make(map[domain.AccessLabelDefinitionID]bool)
			}
			definitions[cap.DefinitionID] = true
		}
	}
	if len(definitions) == 0 {
		return w, nil
	}
	return &preparedBindingAccessLabelReader{
		semanticAuthorityWriteTx: w, plan: plan, recordReceipts: recordReceipts, bindingID: binding.ID,
		scope: domain.ScopeAnchor{Type: string(binding.ResourceType), ID: binding.ResourceID}, definitions: definitions,
	}, nil
}

func (w *preparedBindingAccessLabelReader) canReadAccessLabelSource() bool {
	return w != nil && w.semanticAuthorityWriteTx != nil && w.authorityWriteTx != nil &&
		w.writeTx != nil && w.tx != nil && !w.closed && w.bundle != nil &&
		w.plan != nil && w.plan.request.kind == kaname.AuthorityBinding && w.plan.native != nil &&
		w.nativeRead != nil && w.nativeRead.boundary == w.plan.native && w.plan.nativeBudget != nil &&
		w.producerBudget == w.plan.nativeBudget && w.nativeRead.budget == w.plan.nativeBudget
}

func (w *preparedBindingAccessLabelReader) accessLabelBindingTransaction() *authorityWriteTx {
	return w.authorityWriteTx
}

func (w *preparedBindingAccessLabelReader) accessLabelBindingPlan() *policyPlan { return w.plan }

func (w *preparedBindingAccessLabelReader) AccessLabelBindingSourcesEnabled() bool {
	return w.canReadAccessLabelSource() && len(w.definitions) > 0
}

func (w *preparedBindingAccessLabelReader) CaptureAccessLabelBindingSource(ctx context.Context, actor domain.Subject, at time.Time, wanted domain.AccessBinding, version int) (kaname.CapturedAccessLabelBindingSource, kaname.SourceReadCost, error) {
	if !w.AccessLabelBindingSourcesEnabled() || wanted.ID == w.bindingID {
		return nil, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	if err := ctx.Err(); err != nil {
		return nil, kaname.SourceReadCost{}, err
	}
	return captureAccessLabelBindingSource(ctx, w, actor, at, wanted, version)
}

func (w *preparedBindingAccessLabelReader) RoleProjectionCheckpointSource(ctx context.Context, id domain.RoleID) (kaname.RoleProjectionSourceSnapshot, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, err
	}
	if !w.AccessLabelBindingSourcesEnabled() || !w.policyGuards["role:"+string(id)] {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return readAccessLabelRoleProjectionSource(ctx, w.semanticAuthorityWriteTx, id)
}

const bindingAccessLabelSourceSQL = `SELECT kaname.authority_binding_access_label_source_v1(
 $1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,$7::timestamptz,
 $8::text,$9::text,$10::text,$11::text,$12::text,$13::text,$14::text,$15::text,$16::text,$17::integer,$18::integer)`

const bindingGen1AccessLabelSourceSQL = `SELECT kaname.authority_binding_gen1_create_source_v1(
 $1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,$7::timestamptz,
 $8::text,$9::text,$10::text,$11::text,$12::text,$13::text,$14::text,$15::text,$16::text,$17::integer,$18::integer)`

func (w *preparedBindingAccessLabelReader) CheckAccessLabelSource(ctx context.Context, actor domain.Subject, at time.Time, c kaname.AccessLabelSourceCandidate) (bool, kaname.SourceReadCost, error) {
	zero := kaname.SourceReadCost{}
	if err := ctx.Err(); err != nil {
		return false, zero, err
	}
	if !w.AccessLabelBindingSourcesEnabled() || actor != w.plan.request.actor || c.Scope != w.scope ||
		!w.definitions[c.DefinitionID] || c.BindingID == w.bindingID || c.BindingSnapshot == nil ||
		!w.policyGuards[subjectPolicyKey(actor)] || !w.policyGuards["role:"+string(c.RoleID)] ||
		(c.Recipient != actor && (c.Recipient.Type != domain.SubjectTypeGroup || !w.policyGuards[subjectPolicyKey(c.Recipient)])) {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	ref, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityApplyAccessLabel, Anchor: c.Scope, DefinitionID: c.DefinitionID})
	if err != nil {
		return false, zero, err
	}
	if err = w.nativeRead.boundary.requireQuestion(w.bundle, subjectPolicyKey(actor), ref.Relation, ref.Object()); err != nil {
		return false, zero, err
	}
	receipt, ok := c.BindingSnapshot.(*capturedAccessLabelBindingSource)
	if !ok || c.Binding.ID != c.BindingID || c.Binding.RoleID != c.RoleID || c.RoleSnapshot.RoleID != c.RoleID ||
		c.RoleSnapshot.Checkpoint != c.Checkpoint || c.Binding.ResourceID != c.Scope.ID ||
		string(c.Binding.ResourceType) != c.Scope.Type || !slices.Contains(c.Binding.Subjects, c.Recipient) ||
		c.Provenance.SourceID != string(c.BindingID) || c.Provenance.RoleID != c.RoleID ||
		c.Provenance.Primitive != "explicit_meta" || c.Provenance.AuthoredRuleFP != c.Provenance.ProjectedRuleFP ||
		!accessLabelSourceDigest(c.Provenance.AuthoredRuleFP) || c.Checkpoint.ModelID != w.bundle.Identity().ModelID ||
		c.Checkpoint.ProjectorVersion != w.bundle.Identity().ProjectorVersion {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	if err = receipt.Validate(w, actor, at, c.Binding, 1); err != nil {
		return false, zero, err
	}
	binding := receipt.Snapshot()
	role := c.RoleSnapshot
	if !accessLabelSourceStamp(binding.RowXmin, binding.RowCTID) || !accessLabelSourceStamp(role.RowXmin, role.RowCTID) {
		return false, zero, kaname.ErrSourceUnconfirmed
	}
	rows, reads := w.plan.nativeBudget.RemainingRows(), w.plan.nativeBudget.RemainingReads()
	var receiptCost kaname.SourceReadCost
	if w.recordReceipts {
		receiptCost = kaname.SourceReadCost{Rows: 2, Reads: 2}
	}
	if rows < kaname.AccessLabelSourceMinimumRows+receiptCost.Rows || reads < kaname.AccessLabelSourceReads+receiptCost.Reads {
		return false, zero, kaname.ErrSourceReadLimit
	}
	var result struct {
		Allowed *bool `json:"allowed"`
		Rows    int   `json:"rows"`
		Reads   int   `json:"reads"`
	}
	query := bindingAccessLabelSourceSQL
	if w.authorityWriteTx.enrolledBindingCreate {
		query = bindingGen1AccessLabelSourceSQL
	}
	err = w.tx.QueryRow(ctx, query, string(w.bindingID), string(actor.Type), string(actor.ID),
		c.Scope.Type, c.Scope.ID, string(c.DefinitionID), at,
		string(c.BindingID), string(c.Recipient.Type), string(c.Recipient.ID), c.Provenance.AuthoredRuleFP,
		string(c.RoleID), binding.RowXmin, binding.RowCTID, role.RowXmin, role.RowCTID, rows, reads).Scan(&result)
	if err != nil {
		cost := kaname.SourceReadCost{Rows: rows, Reads: reads}
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "54000" {
			return false, cost, errors.Join(kaname.ErrSourceReadLimit, err)
		}
		return false, cost, errors.Join(kaname.ErrSourceUnconfirmed, err)
	}
	if result.Allowed == nil || result.Rows < kaname.AccessLabelSourceMinimumRows+receiptCost.Rows || result.Rows > rows ||
		result.Reads != kaname.AccessLabelSourceReads+receiptCost.Reads {
		return false, kaname.SourceReadCost{Rows: rows, Reads: reads}, kaname.ErrCanonicalSourceInvalid
	}
	// The policy caller charges the shared source-check contract. Only this writer
	// has the additional custody check and point update on the same budget.
	if w.recordReceipts {
		if err := w.ChargeSourceRead(receiptCost); err != nil {
			return false, zero, err
		}
	}
	return *result.Allowed, kaname.SourceReadCost{Rows: result.Rows - receiptCost.Rows, Reads: result.Reads - receiptCost.Reads}, ctx.Err()
}

var _ kaname.RoleProjectionSourceReader = (*preparedBindingAccessLabelReader)(nil)
var _ kaname.AccessLabelBindingSourceReader = (*preparedBindingAccessLabelReader)(nil)
var _ kaname.AccessLabelSourceReader = (*preparedBindingAccessLabelReader)(nil)
