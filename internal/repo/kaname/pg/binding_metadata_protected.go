// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type bindingProtectedUpdate struct {
	gen1  bool
	id    domain.AccessBindingID
	xmin  string
	ctid  string
	old   json.RawMessage
	patch json.RawMessage
	work  int
}

func captureBindingProtectedUpdate(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget, in kaname.BindingMetadataDecision) (*bindingProtectedUpdate, error) {
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return nil, err
	}
	u := &bindingProtectedUpdate{id: in.ID, work: metadataProtectedWorkLimit}
	if err := tx.QueryRow(ctx, `SELECT b.xmin::text,b.ctid::text,to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE b.id=$1`,
		string(in.ID)).Scan(&u.xmin, &u.ctid, &u.old); err != nil {
		return nil, err
	}
	var err error
	u.patch, err = bindingProtectedUpdatePatch(in)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func bindingProtectedUpdatePatch(in kaname.BindingMetadataDecision) (json.RawMessage, error) {
	access, err := marshalLabels(in.AccessLabels)
	if err != nil {
		return nil, err
	}
	patch := map[string]any{"access_labels": json.RawMessage(access)}
	if in.ApplyDeletionProtection {
		patch["deletion_protection"] = in.DeletionProtection
	}
	if in.ApplyLabels {
		ordinary, err := marshalLabels(in.Labels)
		if err != nil {
			return nil, err
		}
		patch["labels"] = json.RawMessage(ordinary)
	}
	return json.Marshal(patch)
}

func (u *bindingProtectedUpdate) prepare(ctx context.Context, tx pgx.Tx, plan *policyPlan, actor domain.Subject) error {
	if !plan.global {
		return kaname.ErrSourceUnconfirmed
	}
	budget := plan.nativeBudget
	var cost protectedMetadataCost
	err := tx.QueryRow(ctx, `SELECT used_rows,used_reads,used_work
 FROM kaname.authority_binding_update_labels_prepare_v1($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8::jsonb,$9,$10,$11)`,
		string(u.id), u.xmin, u.ctid, u.old, u.patch, string(actor.Type), string(actor.ID), plan.epochs,
		budget.RemainingRows(), budget.RemainingReads(), u.work).Scan(&cost.Rows, &cost.Reads, &cost.Work)
	if err != nil {
		return mapProtectedBindingUpdateError(err)
	}
	return (&metadataStage{plan: plan}).chargeProtected(cost, &u.work)
}

func (u *bindingProtectedUpdate) prepareEnrolled(ctx context.Context, tx pgx.Tx, plan *policyPlan, actor domain.Subject,
	e *EnrolledBindingMetadataWriter, population json.RawMessage,
) (time.Time, error) {
	if !plan.global || e == nil {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	u.gen1 = true
	budget := plan.nativeBudget
	id := e.policy.bundle.Identity()
	var result struct {
		protectedMetadataCost
		Entered time.Time
	}
	err := tx.QueryRow(ctx, `SELECT kaname.authority_binding_gen1_protected_prepare_v1(
 $1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17)`,
		string(u.id), u.xmin, u.ctid, u.old, u.patch, string(actor.Type), string(actor.ID), id.ModelID, id.CatalogID, id.ProjectorVersion,
		population, plan.epochs, e.runtimeOID, e.runtimeName, budget.RemainingRows(), budget.RemainingReads(), u.work).Scan(&result)
	if err != nil {
		return time.Time{}, mapProtectedBindingUpdateError(err)
	}
	if result.Entered.IsZero() {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	return result.Entered, (&metadataStage{plan: plan}).chargeProtected(result.protectedMetadataCost, &u.work)
}

func (u *bindingProtectedUpdate) enrolledPhase(ctx context.Context, tx pgx.Tx, actor domain.Subject,
	budget *relverdict.AdministrativeReadBudget, phase string, payload json.RawMessage, result any,
) error {
	return tx.QueryRow(ctx, `SELECT kaname.authority_binding_gen1_protected_phase_v1($1,$2::jsonb,$3,$4,$5,$6,$7)`,
		phase, payload, string(actor.Type), string(actor.ID), budget.RemainingRows(), budget.RemainingReads(), u.work).Scan(result)
}

func (u *bindingProtectedUpdate) retentionInputs(ctx context.Context, tx pgx.Tx, actor domain.Subject,
	budget *relverdict.AdministrativeReadBudget, payload json.RawMessage,
) (json.RawMessage, error) {
	var envelope json.RawMessage
	var err error
	if u.gen1 {
		err = u.enrolledPhase(ctx, tx, actor, budget, "inputs", payload, &envelope)
	} else {
		err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_update_labels_inputs_v1($1::jsonb,$2,$3,$4,$5,$6)`,
			payload, string(actor.Type), string(actor.ID), budget.RemainingRows(), budget.RemainingReads(), u.work).Scan(&envelope)
	}
	return envelope, mapProtectedBindingUpdateError(err)
}

func (u *bindingProtectedUpdate) freeze(ctx context.Context, w *authorityWriteTx, plan *policyPlan, actor domain.Subject, bundle *granteffect.Bundle) error {
	budget := plan.nativeBudget
	stage := &metadataStage{plan: plan}
	oldEnvelope, err := u.retentionInputs(ctx, w.tx, actor, budget, u.patch)
	if err != nil {
		return err
	}
	oldDesired, err := stage.compileProtectedDesired(ctx, bundle, oldEnvelope, &u.work)
	if err != nil {
		return err
	}
	oldProposal, err := json.Marshal(map[string]json.RawMessage{"old_desired": oldDesired})
	if err != nil {
		return err
	}
	newEnvelope, err := u.retentionInputs(ctx, w.tx, actor, budget, oldProposal)
	if err != nil {
		return err
	}
	desired, err := stage.compileProtectedDesired(ctx, bundle, newEnvelope, &u.work)
	if err != nil {
		return err
	}
	var cost protectedMetadataCost
	if u.gen1 {
		err = u.enrolledPhase(ctx, w.tx, actor, budget, "reserve", desired, &cost)
	} else {
		err = w.tx.QueryRow(ctx, `SELECT kaname.authority_binding_update_labels_reserve_v1($1::jsonb,$2,$3,$4,$5,$6)`,
			desired, string(actor.Type), string(actor.ID), budget.RemainingRows(), budget.RemainingReads(), u.work).Scan(&cost)
	}
	if err != nil {
		return mapProtectedBindingUpdateError(err)
	}
	return stage.chargeProtected(cost, &u.work)
}

type protectedBindingMetadataTx struct {
	*semanticAuthorityWriteTx
	tx     pgx.Tx
	budget *relverdict.AdministrativeReadBudget
	actor  domain.Subject
	staged *bindingProtectedUpdate
}

var _ kaname.SemanticSourceReader = (*protectedBindingMetadataTx)(nil)

func (w *protectedBindingMetadataTx) AccessBindingsW() ab.WriterIface {
	return &protectedBindingMetadataPort{WriterIface: w.semanticAuthorityWriteTx.AccessBindingsW(), writer: w}
}

type protectedBindingMetadataPort struct {
	ab.WriterIface
	writer *protectedBindingMetadataTx
}

func (p *protectedBindingMetadataPort) UpdateProtectedBindingMetadata(ctx context.Context, in kaname.BindingMetadataDecision) (domain.AccessBinding, error) {
	w := p.writer
	if in.ID != w.staged.id || !in.ApplyAccessLabels || w.budget == nil {
		return domain.AccessBinding{}, kaname.ErrSourceUnconfirmed
	}
	patch, err := bindingProtectedUpdatePatch(in)
	if err != nil {
		return domain.AccessBinding{}, err
	}
	var cost protectedMetadataCost
	if err = w.tx.QueryRow(ctx, `SELECT kaname.authority_binding_update_labels_execute_v1($1,$2::jsonb,$3,$4,$5,$6,$7)`,
		string(in.ID), patch, string(w.actor.Type), string(w.actor.ID), w.budget.RemainingRows(), w.budget.RemainingReads(), w.staged.work).Scan(&cost); err != nil {
		return domain.AccessBinding{}, mapProtectedBindingUpdateError(err)
	}
	stage := &metadataStage{plan: &policyPlan{nativeBudget: w.budget}}
	if err = stage.chargeProtected(cost, &w.staged.work); err != nil {
		return domain.AccessBinding{}, err
	}
	if err = chargeNativePolicyBudget(w.budget, 1, 1); err != nil {
		return domain.AccessBinding{}, err
	}
	updated, err := w.AccessBindings().Get(ctx, in.ID)
	if err != nil {
		return domain.AccessBinding{}, err
	}
	if !maps.Equal(updated.AccessLabels, in.AccessLabels) {
		return domain.AccessBinding{}, kaname.ErrSourceUnconfirmed
	}
	return updated, nil
}

func (u *bindingProtectedUpdate) executeEnrolled(ctx context.Context, tx pgx.Tx, plan *policyPlan, actor domain.Subject) error {
	var cost protectedMetadataCost
	if err := u.enrolledPhase(ctx, tx, actor, plan.nativeBudget, "execute", u.patch, &cost); err != nil {
		return mapProtectedBindingUpdateError(err)
	}
	return (&metadataStage{plan: plan}).chargeProtected(cost, &u.work)
}

func mapProtectedBindingUpdateError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	if pgErr.ConstraintName == "binding_update_apply" {
		return errors.Join(iamerr.ErrPermissionDenied, err)
	}
	if pgErr.Code == "P1034" {
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	}
	return mapBindingObjectLabelError(err)
}

var _ kaname.ProtectedBindingMetadataWriter = (*protectedBindingMetadataPort)(nil)
