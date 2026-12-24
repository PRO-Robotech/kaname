// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/anypb"
)

type EnrolledGroupMetadataWriter struct {
	seat *EnrolledBindingMetadataWriter
}

// NewEnrolledGroupMetadataWriter consumes the same independently attested LOGIN
// as the binding writer, with its own Group exports and ordinary-column checks.
func NewEnrolledGroupMetadataWriter(ctx context.Context, base *EnrolledBindingMetadataWriter) (*EnrolledGroupMetadataWriter, error) {
	if base == nil || base.policy == nil || base.policy.repo == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var ready bool
	err := base.policy.repo.master.QueryRow(ctx, groupGen1EnrollmentSQL, base.runtimeOID, base.runtimeName).Scan(&ready)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return &EnrolledGroupMetadataWriter{base}, nil
}

// ValidateGroupGen1MetadataGuard is also required on installations without an
// enrolled writer. Those replicas may only persist label changes proved safe by SQL.
func (r *Repository) ValidateGroupGen1MetadataGuard(ctx context.Context) error {
	var ready bool
	if err := r.master.QueryRow(ctx, groupGen1GuardSQL).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return nil
}

func (e *EnrolledGroupMetadataWriter) UpdateGroupMetadata(ctx context.Context, actor domain.Subject, g domain.Group, mask []string) (domain.Group, []string, error) {
	updated, changed, _, err := e.updateGroupMetadata(ctx, actor, g, mask, nil, nil)
	return updated, changed, err
}

// UpdateGroupMetadataWithChange commits the enrolled Group update and its
// operation result on the same connection and in the same attempt.
func (e *EnrolledGroupMetadataWriter) UpdateGroupMetadataWithChange(ctx context.Context, actor domain.Subject, g domain.Group, mask []string, change kaname.ResourceChange, encode func(domain.Group) (*anypb.Any, error)) (domain.Group, []string, *anypb.Any, error) {
	if encode == nil {
		return domain.Group{}, nil, nil, kaname.ErrSourceUnconfirmed
	}
	return e.updateGroupMetadata(ctx, actor, g, mask, change, encode)
}

func (e *EnrolledGroupMetadataWriter) updateGroupMetadata(ctx context.Context, actor domain.Subject, g domain.Group, mask []string, change kaname.ResourceChange, encode func(domain.Group) (*anypb.Any, error)) (domain.Group, []string, *anypb.Any, error) {
	if e == nil || e.seat == nil || actor.Validate() != nil || g.ID == "" ||
		(!slices.Contains(mask, "labels") && !slices.Contains(mask, "access_labels")) {
		return domain.Group{}, nil, nil, kaname.ErrInvalidAuthorityFencePlan
	}
	request := groupAccessLabelRequest(g, mask)
	request.enrolledGroup = true
	patch, err := prepareMetadataMutationPatch(request)
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	attemptCtx := context.WithValue(ctx, preparedReadBudgetKey{}, preparedAdministrativeReadBudget(ctx))
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		commitStarted := false
		updated, changed, reply, err := e.updateOnce(attemptCtx, request, actor, patch, change, encode, &commitStarted)
		if err == nil {
			return updated, changed, reply, nil
		}
		if ctx.Err() != nil {
			return domain.Group{}, nil, nil, ctx.Err()
		}
		if !preparedRetryable(err, commitStarted) {
			return domain.Group{}, nil, nil, err
		}
		last = err
	}
	return domain.Group{}, nil, nil, fmt.Errorf("group metadata retry exhausted: %w", errors.Join(last, iamerr.ErrAborted))
}

func (e *EnrolledGroupMetadataWriter) updateOnce(ctx context.Context, request metadataMutation, actor domain.Subject, patch metadataMutationPatch, change kaname.ResourceChange, encode func(domain.Group) (*anypb.Any, error), commitStarted *bool) (_ domain.Group, _ []string, _ *anypb.Any, resultErr error) {
	policy := e.seat.policy
	conn, err := policy.repo.master.Acquire(ctx)
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	defer conn.Release()
	rr, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	defer func() { resultErr = preparedEntryFailure(resultErr, policyRollback(ctx, rr)) }()
	metadata := MetadataMutationWriters{policy: policy}
	stage, err := metadata.stage(ctx, rr, request, actor, patch)
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	if stage.grant != nil {
		defer stage.grant.source.lifetime.close()
	}
	if err := rr.Commit(ctx); err != nil {
		return domain.Group{}, nil, nil, err
	}
	population, err := stage.plan.population.json()
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	defer func() { resultErr = preparedEntryFailure(resultErr, policyRollback(ctx, tx)) }()
	protected := slices.Contains(stage.changed, "access_labels")
	if !protected {
		// The ordinary command uses the same physical OLD. An unchanged
		// protected mask still requires v_update, without writing that map.
		patch.AccessLabels = nil
	}
	encoded, err := json.Marshal(patch)
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	apply := e.applyOrdinary
	if protected {
		apply = e.applyProtected
	}
	var finish kaname.FinishResourceChange
	beforeWrite := func(w *authorityWriteTx, at time.Time) (*domain.Group, error) {
		if change == nil {
			return nil, nil
		}
		command := &enrolledGroupOperationWriter{authorityWriteTx: w, at: at, protected: protected}
		var err error
		finish, err = change(ctx, command, domain.ResourceRef{Type: "iam.group", ID: request.id}, stage.account)
		if err == nil && finish == nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		return command.updated, err
	}
	updated, err := apply(ctx, tx, stage, actor, encoded, population, beforeWrite)
	if err != nil {
		return domain.Group{}, nil, nil, err
	}
	var reply *anypb.Any
	if encode != nil {
		reply, err = encode(updated)
		if err != nil {
			return domain.Group{}, nil, nil, err
		}
	}
	if finish != nil {
		if err := finish(ctx, reply); err != nil {
			return domain.Group{}, nil, nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return domain.Group{}, nil, nil, err
	}
	*commitStarted = true
	if err := tx.Commit(ctx); err != nil {
		return domain.Group{}, nil, nil, resourceStandingError(err)
	}
	return updated, stage.changed, reply, nil
}

func (e *EnrolledGroupMetadataWriter) applyOrdinary(ctx context.Context, tx pgx.Tx, stage *metadataStage, actor domain.Subject, encoded, population json.RawMessage, beforeWrite func(*authorityWriteTx, time.Time) (*domain.Group, error)) (domain.Group, error) {
	policy := e.seat.policy
	request := stage.request
	var entered time.Time
	var audit *string
	if len(stage.changed) != 0 {
		id := string(stage.auditID)
		audit = &id
	}
	id := policy.bundle.Identity()
	if err := chargeNativePolicyBudget(stage.plan.nativeBudget, 32, 32); err != nil {
		return domain.Group{}, err
	}
	err := tx.QueryRow(ctx, `SELECT kaname.authority_group_gen1_metadata_prepare_v1(
        jsonb_build_object('type',$1::text,'id',$2::text),$3,jsonb_build_array($4::text,$5::text,$6::jsonb),$7,$8,
        $9,$10,$11,$12,$13,$14)`, string(actor.Type), string(actor.ID), request.id, stage.xmin, stage.ctid, stage.old, encoded, audit,
		id.ModelID, id.CatalogID, id.ProjectorVersion, population, e.seat.runtimeOID, e.seat.runtimeName).Scan(&entered)
	if err != nil {
		return domain.Group{}, groupGen1ExecutionError(err)
	}
	w := &authorityWriteTx{population: stage.plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entered.UTC()}, producerBudget: stage.plan.nativeBudget}
	if err := policy.protectPolicyPlan(ctx, w, stage.plan); err != nil {
		return domain.Group{}, err
	}
	if stage.grant != nil {
		if err := stage.grant.recheck(ctx, w); err != nil {
			return domain.Group{}, err
		}
		if err := stage.grant.verifyProjections(ctx, newSemanticAuthorityWriter(w, policy.bundle)); err != nil {
			return domain.Group{}, err
		}
	}
	if err := policy.protectPolicyPlan(ctx, w, stage.plan); err != nil {
		return domain.Group{}, err
	}
	if err := w.requireActiveEffect(ctx, stage.account, stage.plan.nativeBudget); err != nil {
		return domain.Group{}, err
	}
	semantic := newSemanticAuthorityWriter(w, policy.bundle)
	allowed, err := semantic.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), "v_update", "iam_group:"+request.id)
	if err != nil {
		return domain.Group{}, err
	}
	if !allowed {
		return domain.Group{}, iamerr.Wrapf(iamerr.ErrPermissionDenied, "Group update authority denied")
	}
	if stage.grant != nil {
		if err := stage.grant.source.lifetime.bind(w); err != nil {
			return domain.Group{}, err
		}
		if err := stage.grant.authorize(ctx, semantic, actor); err != nil {
			return domain.Group{}, err
		}
	}
	if applied, err := beforeWrite(w, w.fence.decisionAt); err != nil {
		return domain.Group{}, err
	} else if applied != nil {
		return *applied, nil
	}
	row := tx.QueryRow(ctx, `SELECT `+groupCols+` FROM jsonb_populate_record(NULL::kaname.groups,
         kaname.authority_group_gen1_metadata_execute_v1(jsonb_build_object('type',$1::text,'id',$2::text),$3))`,
		string(actor.Type), string(actor.ID), w.fence.decisionAt)
	updated, err := scanGroup(row)
	if err != nil {
		classified := groupGen1ExecutionError(err)
		if errors.Is(classified, iamerr.ErrUnavailable) || errors.Is(classified, iamerr.ErrPermissionDenied) {
			return domain.Group{}, classified
		}
		return domain.Group{}, mapErr(err, "Group.Update", request.name)
	}
	return updated, nil
}

// The owner command can be retired or re-enrolled after the API selects the
// executor. Mark the obsolete capability separately from a policy decision.
func groupGen1ExecutionError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	if pgErr.Code == "42501" {
		switch {
		case pgErr.ConstraintName == "group_gen1_metadata_grant":
			return errors.Join(iamerr.ErrPermissionDenied, err)
		case pgErr.ConstraintName == "group_gen1_metadata_contract", pgErr.Routine == "aclcheck_error":
			return errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	if pgErr.Code == "42883" || pgErr.Code == "P1036" {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	return err
}
