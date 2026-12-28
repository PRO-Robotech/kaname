// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"

	"github.com/jackc/pgx/v5"
)

// EnrolledBindingMetadataWriter only issues the fixed AccessBinding.Update
// operation. Its enrolled pool only executes the closed metadata commands.
type EnrolledBindingMetadataWriter struct {
	policy      *GrantPolicyWriters
	runtimeOID  uint32
	runtimeName string
}

func NewEnrolledBindingMetadataWriter(ctx context.Context, shared, seat *Repository, bundle *granteffect.Bundle) (*EnrolledBindingMetadataWriter, error) {
	if shared == nil || seat == nil || shared.master == nil || seat.master == nil || shared.master == seat.master || seat.slave != nil ||
		shared.fullContract != nil || seat.fullContract != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	a, b := shared.master.Config().ConnConfig, seat.master.Config().ConnConfig
	if a.Host != b.Host || a.Port != b.Port || a.Database != b.Database || len(a.Fallbacks) != len(b.Fallbacks) {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	for i, fallback := range a.Fallbacks {
		other := b.Fallbacks[i]
		if fallback == nil || other == nil || fallback.Host != other.Host || fallback.Port != other.Port {
			return nil, kaname.ErrInvalidAuthorityFencePlan
		}
	}
	if err := shared.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	w := &EnrolledBindingMetadataWriter{policy: policy}
	err = shared.master.QueryRow(ctx, `SELECT oid,rolname::text FROM pg_catalog.pg_roles WHERE rolname=session_user AND current_user=session_user`).Scan(&w.runtimeOID, &w.runtimeName)
	if err != nil {
		return nil, err
	}
	var ready bool
	id := bundle.Identity()
	err = seat.master.QueryRow(ctx, enrolledBindingMetadataContractSQL, w.runtimeOID, w.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&ready)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return w, nil
}

// CheckBindingMetadataScope performs the same live scope decision for
// synchronous admission and rolls its authorization-only transaction back.
func (e *EnrolledBindingMetadataWriter) CheckBindingMetadataScope(ctx context.Context, actor domain.Subject, id domain.AccessBindingID) error {
	_, _, err := e.update(ctx, actor, kaname.BindingMetadataDecision{ID: id}, true)
	return err
}

func (e *EnrolledBindingMetadataWriter) UpdateBindingMetadata(ctx context.Context, actor domain.Subject, in kaname.BindingMetadataDecision) (domain.AccessBinding, bool, error) {
	return e.update(ctx, actor, in, false)
}

func (e *EnrolledBindingMetadataWriter) update(ctx context.Context, actor domain.Subject, in kaname.BindingMetadataDecision, checkOnly bool) (domain.AccessBinding, bool, error) {
	if e == nil || e.policy == nil || in.ID == "" || actor.Validate() != nil ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return domain.AccessBinding{}, false, kaname.ErrInvalidAuthorityFencePlan
	}
	if in.ApplyAccessLabels {
		if err := in.AccessLabels.Validate(); err != nil {
			return domain.AccessBinding{}, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument access_labels: %s", err)
		}
		in.Labels, in.AccessLabels = maps.Clone(in.Labels), maps.Clone(in.AccessLabels)
	}
	patch := make(map[string]any, 2)
	if in.ApplyDeletionProtection {
		patch["deletion_protection"] = in.DeletionProtection
	}
	if in.ApplyLabels {
		encoded, err := marshalLabels(in.Labels)
		if err != nil {
			return domain.AccessBinding{}, false, err
		}
		patch["labels"] = json.RawMessage(encoded)
	}
	patchJSON, err := json.Marshal(patch)
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	attemptCtx := context.WithValue(ctx, preparedReadBudgetKey{}, preparedAdministrativeReadBudget(ctx))
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		commitStarted := false
		result, changed, err := e.updateOnce(attemptCtx, actor, in, patchJSON, checkOnly, &commitStarted)
		if err == nil {
			return result, changed, nil
		}
		if preparedCleanupFailed(err) {
			return domain.AccessBinding{}, false, err
		}
		if ctx.Err() != nil {
			return domain.AccessBinding{}, false, ctx.Err()
		}
		if !preparedRetryable(err, commitStarted) {
			return domain.AccessBinding{}, false, err
		}
		last = err
	}
	return domain.AccessBinding{}, false, fmt.Errorf("binding metadata retry exhausted: %w", errors.Join(last, iamerr.ErrAborted))
}

func (e *EnrolledBindingMetadataWriter) updateOnce(ctx context.Context, actor domain.Subject, in kaname.BindingMetadataDecision, patch json.RawMessage, checkOnly bool, commitStarted *bool) (_ domain.AccessBinding, _ bool, resultErr error) {
	p := e.policy
	conn, err := p.repo.master.Acquire(ctx)
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	defer conn.Release()
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	defer func() { resultErr = preparedEntryFailure(resultErr, policyRollback(ctx, snapshot)) }()
	reader := &readTx{tx: snapshot}
	binding, err := reader.AccessBindings().Get(ctx, in.ID)
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	scope := domain.ScopeAnchor{Type: string(binding.ResourceType), ID: binding.ResourceID}
	questions := newNativePolicyQuestions()
	if err := questions.bindingMetadata(actor, binding); err != nil {
		return domain.AccessBinding{}, false, err
	}
	req := policyWriteRequest{actor: actor, kind: kaname.AuthorityBinding, global: true, nativeQuestions: questions,
		owners: []kaname.AuthorityOwnerRef{{Kind: "binding", ID: string(in.ID)}}}
	var capture *metadataGrantCapture
	budget := preparedAdministrativeReadBudget(ctx)
	if err := chargeNativePolicyBudget(budget, 2, 2); err != nil {
		return domain.AccessBinding{}, false, err
	}
	var old json.RawMessage
	var protectedUpdate *bindingProtectedUpdate
	protectedChange := in.ApplyAccessLabels && !maps.Equal(binding.AccessLabels, in.AccessLabels)
	preserveMetadata := !checkOnly && !protectedChange && !in.ApplyDeletionProtection && !in.ApplyLabels
	if in.ApplyAccessLabels && (binding.System || binding.DelegationID != "" ||
		binding.Scope.ValidateAgainst(scope.Type, scope.ID) != nil) {
		return domain.AccessBinding{}, false, iamerr.ErrFailedPrecondition
	}
	if protectedChange {
		protectedUpdate, err = captureBindingProtectedUpdate(ctx, snapshot, budget, in)
	} else {
		err = snapshot.QueryRow(ctx, `SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b))
 FROM ONLY kaname.access_bindings b WHERE b.id=$1`, string(in.ID)).Scan(&old)
	}
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	if in.ApplyLabels || in.ApplyAccessLabels {
		capture, err = p.captureBindingMetadataGrant(ctx, snapshot, binding, in)
		if err != nil {
			return domain.AccessBinding{}, false, err
		}
		defer capture.source.lifetime.close()
		if (capture.retained != nil) != protectedChange {
			return domain.AccessBinding{}, false, kaname.ErrSourceUnconfirmed
		}
		if err := capture.addBindingGrantQuestions(&req); err != nil {
			return domain.AccessBinding{}, false, err
		}
	}
	plan, err := p.discoverPolicyPlanWithRows(ctx, snapshot, req, 0, budget)
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	if err := snapshot.Commit(ctx); err != nil {
		return domain.AccessBinding{}, false, err
	}
	population, err := plan.population.json()
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	defer func() { resultErr = preparedEntryFailure(resultErr, policyRollback(ctx, tx)) }()
	var entered time.Time
	if protectedUpdate != nil {
		entered, err = protectedUpdate.prepareEnrolled(ctx, tx, plan, actor, e, population)
	} else {
		if preserveMetadata {
			// A protected-label request can already match the stored labels. The
			// signed writer requires a nonempty patch to finalize. Preserving the
			// observed flag lets it complete without changing the binding.
			patch = json.RawMessage(`{"deletion_protection":` + strconv.FormatBool(binding.DeletionProtection) + `}`)
		}
		id := p.bundle.Identity()
		err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_gen1_metadata_prepare_v1(
     jsonb_build_object('type',$1::text,'id',$2::text),$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			string(actor.Type), string(actor.ID), string(in.ID), old, patch, id.ModelID, id.CatalogID, id.ProjectorVersion, population,
			e.runtimeOID, e.runtimeName).Scan(&entered)
	}
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	w := &authorityWriteTx{population: plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entered.UTC()}}
	if err := p.protectPolicyPlan(ctx, w, plan); err != nil {
		return domain.AccessBinding{}, false, err
	}
	if protectedUpdate != nil {
		if err := protectedUpdate.freeze(ctx, w, plan, actor, p.bundle); err != nil {
			return domain.AccessBinding{}, false, err
		}
	}
	semantic := newSemanticAuthorityWriter(w, p.bundle)
	if capture != nil {
		if err := capture.recheck(ctx, w); err != nil {
			return domain.AccessBinding{}, false, err
		}
		if err := capture.verifyProjections(ctx, semantic); err != nil {
			return domain.AccessBinding{}, false, err
		}
	}
	if err := p.protectPolicyPlan(ctx, w, plan); err != nil {
		return domain.AccessBinding{}, false, err
	}
	// The checker captures the fence timestamp when it is created.
	semantic = newSemanticAuthorityWriter(w, p.bundle)
	if err := requireBindingUpdateMethod(ctx, semantic, actor, binding.ID); err != nil {
		return domain.AccessBinding{}, false, err
	}
	if capture != nil {
		if err := capture.source.lifetime.bind(w); err != nil {
			return domain.AccessBinding{}, false, err
		}
		if err := capture.authorize(ctx, semantic, actor); err != nil {
			return domain.AccessBinding{}, false, err
		}
	}
	if err := grantpolicy.RequireScopeAdministration(ctx, semantic, actor, scope); err != nil {
		return domain.AccessBinding{}, false, err
	}
	if checkOnly {
		return binding, false, nil
	}
	var changed bool
	if protectedUpdate != nil {
		err = protectedUpdate.executeEnrolled(ctx, tx, plan, actor)
		changed = true
	} else {
		err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_gen1_metadata_execute_v1(jsonb_build_object('type',$1::text,'id',$2::text),$3)`,
			string(actor.Type), string(actor.ID), w.fence.decisionAt).Scan(&changed)
	}
	if err != nil {
		return domain.AccessBinding{}, false, err
	}
	updated := binding
	if !preserveMetadata {
		updated, err = w.AccessBindings().Get(ctx, in.ID)
		if err != nil {
			return domain.AccessBinding{}, false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return domain.AccessBinding{}, false, err
	}
	if err := shared.RecordOperationEffect(ctx, w); err != nil {
		return domain.AccessBinding{}, false, err
	}
	*commitStarted = true
	if err := w.Commit(ctx); err != nil {
		return domain.AccessBinding{}, false, err
	}
	return updated, changed, nil
}

// Verify the functions that can admit, execute or suppress a gen1 label
// refusal together. A stale body or a default grant to another LOGIN cannot
// satisfy the constructor's installation proof.
const enrolledBindingMetadataCatalogSQL = `
, expected(signature,digest,definer,exported) AS (VALUES
 ('kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text)','55f92d205b2b79e85cef7920320c6171e3e5082a97f10fec17f520646929c8aa',true,true),
 ('kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)','2920433da7cdcebdc7264efcca24b3c71c343d200b889a56436b95648c960cb4',true,true),
 ('kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)','26a83f4084196b51841b1aba9206b7916bb6a567b63a26e78a537bc16265e99c',true,true),
 ('kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','296cb9509db91f63d677d5002976ea32637025adf061b96ba95d3bba8c87dc0b',true,true),
 ('kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)','3a4a9b0a120556e25d3d2e97990b8e7e47a3d68df1dbc5710b6dd16184693332',false,false),
 ('kaname.authority_binding_gen1_metadata_install_v1()','499ae1bbc95b84c887a7e5858d6e197f3fc682173274ec55b633078214b69015',false,false),
 ('kaname._authority_binding_gen1_label_guard_v1()','0b04fe1a658e0db4befd8e2df0d68f2983ae93e2ac1d1b6e16a67aaa73aca2ff',true,false)
), authority_owner AS (
 SELECT c.relowner FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol' AND c.relowner=n.nspowner
), verified AS (
 SELECT p.oid FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure(e.signature)
 JOIN authority_owner o ON o.relowner=p.proowner
 CROSS JOIN executor seat
 WHERE p.prokind='f' AND p.provolatile='v' AND p.prosecdef=e.definer
   AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.proparallel='u'
   AND NOT (p.proretset OR p.proisstrict OR p.proleakproof) AND p.pronargdefaults=0 AND p.provariadic=0
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
   AND has_function_privilege(seat.oid,p.oid,'EXECUTE')=e.exported
   AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND (NOT e.exported OR a.grantee<>seat.oid OR a.grantor<>p.proowner OR a.is_grantable))
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
)
SELECT (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected)
 AND EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.access_bindings'::regclass
   AND t.tgname='binding_gen1_metadata_grant' AND t.tgfoid='kaname._authority_binding_gen1_label_guard_v1()'::regprocedure
   AND t.tgenabled='O' AND t.tgtype=17 AND NOT t.tgisinternal AND t.tgattr=''::int2vector
   AND substring(pg_get_triggerdef(t.oid,false) FROM ' WHEN (.*) EXECUTE FUNCTION ')='((old.labels IS DISTINCT FROM new.labels))')
 AND NOT EXISTS(SELECT FROM executor seat WHERE
   has_column_privilege(seat.oid,'kaname.access_bindings','access_labels','UPDATE')
   OR has_column_privilege(seat.oid,'kaname.access_bindings','labels','UPDATE')
   OR has_column_privilege(seat.oid,'kaname.access_bindings','deletion_protection','UPDATE'))`

const enrolledBindingMetadataContractSQL = `WITH executor(oid) AS (VALUES (session_user::regrole::oid))` + enrolledBindingMetadataCatalogSQL + `
 AND current_user=session_user AND kaname.authority_role_actor_pair_ready_v1($1,$2)
 AND kaname.authority_staged_contract_validate_v3()
 AND EXISTS(SELECT FROM kaname.authority_protocol_read_bundle() b WHERE (b.model_id,b.catalog_id,b.projector_version)=($3,$4,$5))`
