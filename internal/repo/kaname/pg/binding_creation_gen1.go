// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// EnrolledBindingCreation uses the existing restricted Gen1 actor seat to
// execute the fixed Binding.Create command.
type EnrolledBindingCreation struct {
	seat *EnrolledBindingMetadataWriter
}

var protectedBindingCreationGrant = grantpolicy.NewProtectedBindingCreationGrant()

// ProtectedBindingCreationGrantProof returns the gates used by the signed command.
func ProtectedBindingCreationGrantProof() grantpolicy.BindingCreationGrantChecks {
	return protectedBindingCreationGrant
}

func NewEnrolledBindingCreation(ctx context.Context, seat *EnrolledBindingMetadataWriter) (*EnrolledBindingCreation, error) {
	if seat == nil || seat.policy == nil || seat.policy.repo == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var ready bool
	err := pgx.BeginTxFunc(ctx, seat.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, bindingGen1CreateReadinessSQL, seat.runtimeOID, seat.runtimeName).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &EnrolledBindingCreation{seat: seat}, nil
}

func (e *EnrolledBindingCreation) CheckProtectedBindingCreation(ctx context.Context, actor domain.Subject, b domain.AccessBinding,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple) error {
	_, _, err := e.run(ctx, actor, b, tuples, nil, true)
	return err
}

func (e *EnrolledBindingCreation) CreateProtectedBinding(ctx context.Context, actor domain.Subject, b domain.AccessBinding,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	validate func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error) (domain.AccessBinding, domain.Role, error) {
	return e.run(ctx, actor, b, tuples, validate, false)
}

type enrolledBindingCreateAttempt struct {
	seat          *EnrolledBindingMetadataWriter
	validate      func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error
	commitStarted bool
	created       domain.AccessBinding
	role          domain.Role
}

func (e *EnrolledBindingCreation) run(ctx context.Context, actor domain.Subject, b domain.AccessBinding,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	validate func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error,
	checkOnly bool) (domain.AccessBinding, domain.Role, error) {
	if e == nil || e.seat == nil || e.seat.policy == nil || tuples == nil || (!checkOnly && validate == nil) {
		return domain.AccessBinding{}, domain.Role{}, kaname.ErrSemanticIdentityUnavailable
	}
	if b.ID == "" || actor.Validate() != nil || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return domain.AccessBinding{}, domain.Role{}, kaname.ErrInvalidAuthorityFencePlan
	}
	if len(b.AccessLabels) == 0 || b.System || b.DelegationID != "" ||
		b.Scope.ValidateAgainst(string(b.ResourceType), b.ResourceID) != nil {
		return domain.AccessBinding{}, domain.Role{}, iamerr.ErrFailedPrecondition
	}
	if err := b.AccessLabels.Validate(); err != nil {
		return domain.AccessBinding{}, domain.Role{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument access_labels: %s", err)
	}
	b.Labels, b.AccessLabels = maps.Clone(b.Labels), maps.Clone(b.AccessLabels)
	ctx = context.WithValue(ctx, preparedReadBudgetKey{}, preparedAdministrativeReadBudget(ctx))
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return domain.AccessBinding{}, domain.Role{}, err
		}
		enrolled := &enrolledBindingCreateAttempt{seat: e.seat, validate: validate}
		last = bindingGen1CreateError(e.seat.policy.bindingDecisionOnce(ctx, actor, b, true, nil, nil, checkOnly, tuples, nil, enrolled, nil), b)
		if last == nil {
			return enrolled.created, enrolled.role, nil
		}
		if !preparedRetryable(last, enrolled.commitStarted) {
			return domain.AccessBinding{}, domain.Role{}, last
		}
	}
	return domain.AccessBinding{}, domain.Role{}, fmt.Errorf("protected binding create retry exhausted: %w", errors.Join(iamerr.ErrAborted, last))
}

func (e *enrolledBindingCreateAttempt) enter(ctx context.Context, conn *pgx.Conn, plan *policyPlan, actor domain.Subject,
	id domain.AccessBindingID, checkOnly bool) (*authorityWriteTx, error) {
	intent := plan.intent(e.seat.policy.bundle)
	if intent.Kind != kaname.AuthorityBinding || intent.Plan.Mode != kaname.AuthorityFenceGlobal ||
		plan.population == nil || !plan.population.valid() || plan.request.actor != actor {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := validateAuthorityIntent(intent); err != nil {
		return nil, err
	}
	owners, err := json.Marshal(append([]kaname.AuthorityOwnerRef{}, intent.Owners...))
	if err != nil {
		return nil, err
	}
	population, err := plan.population.json()
	if err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	identity := intent.Bundle.Identity()
	var entered time.Time
	err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_gen1_create_enter_v1(
		$1::text,jsonb_build_object('type',$2::text,'id',$3::text),$4::boolean,$5::jsonb,$6,$7,$8,$9::jsonb,$10::oid,$11)`,
		string(id), string(actor.Type), string(actor.ID), checkOnly, owners, identity.ModelID, identity.CatalogID,
		identity.ProjectorVersion, population, e.seat.runtimeOID, e.seat.runtimeName).Scan(&entered)
	if err != nil {
		return nil, preparedEntryFailure(err, policyRollback(ctx, tx))
	}
	return &authorityWriteTx{
		writeTx:    &writeTx{readTx: readTx{tx: tx}},
		fence:      authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entered.UTC()},
		population: plan.population, enrolledBindingCreate: true,
	}, nil
}

func (e *enrolledBindingCreateAttempt) prepare(ctx context.Context, w *authorityWriteTx, b domain.AccessBinding,
	actor domain.Subject, prepaid kaname.SourceReadCost, checkOnly bool) error {
	_, raw, err := bindingSequenceInput(b, actor, prepaid, nil, true, false)
	if err != nil {
		return err
	}
	targets := make([]map[string]string, 0, len(b.HeldTargets))
	for _, r := range b.HeldTargets {
		targets = append(targets, map[string]string{"type": r.Type, "id": r.ID})
	}
	held, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	auditIDs := []string{}
	if !checkOnly {
		auditIDs = make([]string, len(b.Subjects))
		for i := range auditIDs {
			auditIDs[i] = newAuditEventID()
		}
	}
	_, err = w.tx.Exec(ctx, `SELECT kaname.authority_binding_gen1_create_prepare_v1($1::jsonb,$2::jsonb,$3::text[])`,
		raw, held, auditIDs)
	return err
}

func (e *enrolledBindingCreateAttempt) reserve(ctx context.Context, w *authorityWriteTx, id domain.AccessBindingID) error {
	_, err := w.tx.Exec(ctx, `SELECT kaname.authority_binding_gen1_create_phase_v1('reserve',$1::text,0,0)`, string(id))
	return err
}

func (e *enrolledBindingCreateAttempt) apply(ctx context.Context, tx pgx.Tx, w kaname.SemanticAuthorityWriter, b domain.AccessBinding,
	role domain.Role, actor domain.Subject, checkOnly bool) error {
	if checkOnly {
		return protectedBindingCreationGrant.Admission.Require(ctx, w, actor, b, role)
	}
	if err := protectedBindingCreationGrant.Write.Require(ctx, w, actor, b, role); err != nil {
		return err
	}
	at := w.AuthorityFence().DecisionAt()
	if b.ExpiresAt != nil && !b.ExpiresAt.After(at) {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument expires_at: binding expired before the decision")
	}
	if err := e.validate(ctx, w, role, b); err != nil {
		return err
	}
	if err := prepareOperationCreation(ctx, tx, preparedAdministrativeReadBudget(ctx)); err != nil {
		return err
	}
	// Preparation has reserved the exact command and all durable outputs.
	// SQL only receives the already signed decision clock.
	created, err := scanAB(tx.QueryRow(ctx, `SELECT `+abCols+` FROM kaname.authority_binding_gen1_create_apply_v1($1::timestamptz)`, at))
	if err != nil {
		return err
	}
	if created.ID != b.ID || !maps.Equal(created.Labels, b.Labels) || !maps.Equal(created.AccessLabels, b.AccessLabels) {
		return kaname.ErrSourceUnconfirmed
	}
	created.Subjects = slices.Clone(b.Subjects)
	e.created, e.role = created, role
	return nil
}

func bindingGen1CreateError(err error, b domain.AccessBinding) error {
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || preparedCleanupFailed(err) {
		return err
	}
	switch pgerr.ConstraintName {
	case "binding_create_target_missing":
		return errors.Join(iamerr.ErrFailedPrecondition, err)
	case "binding_create_recipient_missing":
		return errors.Join(iamerr.ErrPermissionDenied, err)
	}
	if pgerr.Code == "23505" || pgerr.Code == "23503" {
		return mapErr(err, "", bindingCreateConflictHint(b))
	}
	return mapBindingObjectLabelError(err)
}

// Pin the readiness command before trusting its answer about the paired LOGIN.
const bindingGen1CreateReadinessSQL = `
SELECT CASE WHEN current_user=session_user AND EXISTS (
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    WHERE n.nspname='kaname' AND p.oid=to_regprocedure('kaname.authority_binding_gen1_create_ready_v1(oid,text)')
      AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
      AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
      AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.proargnames=ARRAY['p_runtime','p_runtime_name'] AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
      AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5d4bb5e3693533fa21d40ffe9f720cdb161169df72433665e1e15dc193d2ff2c'
      AND has_function_privilege(p.oid,'EXECUTE')
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE a.grantee<>p.proowner AND (a.grantee<>current_user::regrole OR a.grantor<>p.proowner OR a.is_grantable
            OR a.privilege_type<>'EXECUTE'))
) THEN kaname.authority_binding_gen1_create_ready_v1($1::oid,$2) ELSE false END`
