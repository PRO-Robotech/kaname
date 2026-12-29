// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The request and authenticated enrollment belong to the same leased
// connection as the role spool. These images are observations for the
// private participant command, which independently locks and compares both.
type roleGen1Sources struct {
	entry    *enrolledRoleMutations
	actor    domain.Subject
	conn     *pgx.Conn
	budget   *relverdict.AdministrativeReadBudget
	physical json.RawMessage
	scope    json.RawMessage
}

type enrolledRoleMutations struct {
	policy      *GrantPolicyWriters
	runtimeOID  uint32
	runtimeName string
}

func (e *enrolledRoleMutations) discover(ctx context.Context, rr pgx.Tx, request kaname.RoleMutationRequest, actor domain.Subject) (*roleMutationStage, error) {
	if e == nil || e.policy == nil || e.policy.repo == nil || e.policy.bundle == nil || e.policy.repo.fullContract != nil || e.runtimeOID == 0 ||
		e.runtimeName == "" || rr == nil || actor != grantpolicy.Actor(ctx) || actor.Validate() != nil ||
		!nativeQuestionToken(string(actor.ID)) || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		request.Role.ID == "" || request.Create == request.Update || (request.Create && !request.Rules) || len(request.SelectorMoves) != 0 {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	r := request.Role
	if (r.AccountID == "") == (r.ProjectID == "") {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	var ready bool
	images := roleGen1Sources{entry: e, actor: actor, conn: rr.Conn(), budget: preparedAdministrativeReadBudget(ctx)}
	if err := chargeNativePolicyBudget(images.budget, 4, 1); err != nil {
		return nil, err
	}
	// Read only ordinary tables available on the enrolled seat. A project
	// scope includes the current physical parent account in the same snapshot.
	err := rr.QueryRow(ctx, `WITH project AS MATERIALIZED (
 SELECT p.account_id,jsonb_build_array(p.xmin::text,p.ctid::text,to_jsonb(p)) AS image
 FROM ONLY kaname.projects p WHERE p.id=nullif($3,'')
)
SELECT current_setting('transaction_isolation')='repeatable read' AND current_user=session_user
       AND kaname.authority_role_actor_pair_ready_v1($4,$5),
       (SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r)) FROM ONLY kaname.roles r WHERE r.id=$1),
       jsonb_build_object('account',(SELECT jsonb_build_array(a.xmin::text,a.ctid::text,to_jsonb(a))
          FROM ONLY kaname.accounts a WHERE a.id=coalesce(nullif($2,''),(SELECT p.account_id FROM project p))),
          'project',(SELECT p.image FROM project p))`,
		string(r.ID), string(r.AccountID), string(r.ProjectID), e.runtimeOID, e.runtimeName).Scan(&ready, &images.physical, &images.scope)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return e.policy.stageRoleMutation(ctx, rr, request, actor, nil, &images)
}

// review issues the database receipts on the same leased connection, then
// checks the native Method, Tier and effective grants against one final
// clock. It neither selects an effect nor exposes the prepared writer.
func (e *enrolledRoleMutations) review(ctx context.Context, conn *pgxpool.Conn, tx pgx.Tx, s *roleMutationStage) (time.Time, error) {
	if e == nil || e.policy == nil || s == nil || s.enrolled == nil || s.enrolled.entry != e ||
		conn == nil || tx == nil || tx.Conn() != s.enrolled.conn || conn.Conn() != s.enrolled.conn ||
		s.plan == nil || !s.plan.global || s.plan.population == nil || s.plan.native == nil || s.plan.nativeBudget == nil ||
		s.enrolled.actor != grantpolicy.Actor(ctx) || s.selectorMove != nil {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	noteRoleCreatePhase(ctx, "prepare-review")
	p, plan, actor := e.policy, s.plan, s.enrolled.actor
	input, err := roleSequenceInput(s.request)
	if err != nil {
		return time.Time{}, err
	}
	population, err := plan.population.json()
	if err != nil {
		return time.Time{}, err
	}
	var binding struct {
		Count int `json:"$count"`
	}
	var guards map[string]json.RawMessage
	if json.Unmarshal(s.epochs, &binding) != nil || binding.Count < 1 || binding.Count > policyDiscoveryRows ||
		json.Unmarshal(plan.epochs, &guards) != nil || len(guards) == 0 || len(guards) > policyDiscoveryGuards {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	budget := plan.nativeBudget
	if s.request.Create {
		// The creation marker belongs to the RC transaction that inserts
		// this role. Reattach it on every fresh attempt, before computing
		// the remaining signed budget and taking the final decision clock.
		if err := prepareOperationCreation(ctx, tx, budget); err != nil {
			return time.Time{}, err
		}
	}
	// The fixed table/sequence footprint, physical role/scope, epoch and
	// enrollment reads precede the separately metered FULL effect compiler.
	if err := chargeNativePolicyBudget(budget, 48+binding.Count, 48); err != nil {
		return time.Time{}, err
	}
	var expectedProjection []byte
	if s.request.Create || s.request.Rules {
		projection := s.projection
		expectedProjection, err = json.Marshal(map[string]any{
			"permissions":  stringSlice(projection.Permissions),
			"selectors":    projection.Selectors,
			"verbs":        append([]domain.RoleVerb{}, projection.Verbs...),
			"refs":         domain.RuleRefsOf(s.request.Role.Rules),
			"capabilities": append([]domain.GrantCapabilityRule{}, projection.Capabilities...),
		})
		if err != nil {
			return time.Time{}, err
		}
	}
	var entered time.Time
	var costBytes json.RawMessage
	id := p.bundle.Identity()
	noteRoleCreatePhase(ctx, "reserve-role")
	err = tx.QueryRow(ctx, `SELECT entered,cost FROM kaname._authority_role_gen1_fence_v1(
        jsonb_build_object('type',$1::text,'id',$2::text),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		string(actor.Type), string(actor.ID), input, s.enrolled.physical, s.enrolled.scope, s.epochs, plan.epochs,
		population, id.ModelID, id.CatalogID, id.ProjectorVersion, e.runtimeOID, e.runtimeName, newAuditEventID(),
		budget.RemainingRows(), budget.RemainingReads(), expectedProjection).Scan(&entered, &costBytes)
	if err != nil {
		// Gen1 review requires a global plan and SQL compares the global binding token.
		if failure, ok := err.(*pgconn.PgError); s.request.Create && ok &&
			failure.Code == "40001" && failure.Message == roleGen1StaleBindingPopulation {
			err = roleCreateBindingPopulationChanged{err}
		}
		return time.Time{}, err
	}
	var cost struct {
		Rows  int                 `json:"rows"`
		Reads int                 `json:"reads"`
		Mode  roleAccessLabelMode `json:"access_label_mode"`
	}
	if entered.IsZero() || json.Unmarshal(costBytes, &cost) != nil || cost.Mode != roleAccessLabelOrdinary {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, cost.Rows, cost.Reads); err != nil {
		return time.Time{}, err
	}
	s.accessLabelMode = cost.Mode
	w := &authorityWriteTx{population: plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entered.UTC()}}
	noteRoleCreatePhase(ctx, "hold-policy")
	if err := p.protectPolicyPlan(ctx, w, plan); err != nil {
		return time.Time{}, err
	}
	noteRoleCreatePhase(ctx, "recheck-roles-and-grants")
	if err := s.lockMutation(ctx, w); err != nil {
		return time.Time{}, err
	}
	if s.grant != nil {
		if err := s.grant.recheck(ctx, newSemanticAuthorityWriter(w, p.bundle), plan); err != nil {
			return time.Time{}, err
		}
	}
	if err := s.prepareOwnAccessLabelRetention(ctx, tx, p.bundle); err != nil {
		return time.Time{}, err
	}
	// Both the policy keys and the global binding token are re-read in the
	// owner operation; its last database call mints the final policy clock.
	if err := chargeNativePolicyBudget(budget, 3*len(guards)+2*binding.Count+24, 24); err != nil {
		return time.Time{}, err
	}
	var final time.Time
	var scanned int
	remaining := budget.RemainingRows()
	noteRoleCreatePhase(ctx, "final-decision-clock")
	err = tx.QueryRow(ctx, `SELECT decision_at,population_rows FROM kaname._authority_role_gen1_decision_clock_v1(
       jsonb_build_object('type',$1::text,'id',$2::text),$3,$4,$5,$6,$7)`,
		string(actor.Type), string(actor.ID), input, e.runtimeOID, e.runtimeName, w.fence.decisionAt, remaining).Scan(&final, &scanned)
	if err != nil {
		return time.Time{}, err
	}
	if !final.After(w.fence.decisionAt) {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	if err := p.bindPolicyPlanClock(ctx, w, plan, final, scanned, remaining); err != nil {
		return time.Time{}, err
	}
	noteRoleCreatePhase(ctx, "authorize")
	if err = w.requireActiveRole(ctx, s.request.Role, budget); err != nil {
		return time.Time{}, err
	}
	prepared := &preparedRoleWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, p.bundle), conn: conn, stage: s}
	if s.grant != nil {
		if err := s.grant.source.lifetime.bind(w); err != nil {
			return time.Time{}, err
		}
	}
	if s.request.Create || s.request.Rules {
		err = grantpolicy.RequireRole(ctx, prepared, actor, s.request.Role, s.request.Create)
	} else {
		err = grantpolicy.RequireRoleMethod(ctx, prepared, actor, s.request.Role, false)
	}
	if err != nil {
		return time.Time{}, err
	}
	if s.grant != nil {
		if err := s.grant.authorize(ctx, prepared); err != nil {
			return time.Time{}, err
		}
	}
	if caps := s.projection.Capabilities; len(caps) != 0 {
		// The role, its scope and the authoring axes are already locked by
		// lockMutation. Charge the physical rereads separately from native
		// visibility questions, which consume the shared checker budget.
		if err := chargeNativePolicyBudget(budget, 3+3*len(caps), 3+3*len(caps)); err != nil {
			return time.Time{}, err
		}
		subject := string(actor.Type) + ":" + string(actor.ID)
		if err := grantpolicy.CheckRoleGrantReferences(ctx, prepared.RolesW(), prepared.SemanticRelationChecker(), subject, s.request.Role, caps); err != nil {
			return time.Time{}, err
		}
	}
	if s.request.Update && s.request.Rules {
		if err := chargeNativePolicyBudget(budget, 2, 2); err != nil {
			return time.Time{}, err
		}
		if err := prepared.RolesW().GuardSystemClassReads(ctx, s.request.Role.ID, s.request.Role.GrantsReadsOnly()); err != nil {
			return time.Time{}, err
		}
	}
	return w.fence.decisionAt, ctx.Err()
}

// Revalidation visits the original RR spool while locking physical rows.
// The enrolled command accounts for those visits in the same budget used
// for staging, its final authorization questions, and any retry.
func (s *roleMutationStage) chargeEnrolledLockWork(rows, reads int) error {
	if s.enrolled == nil {
		return nil
	}
	return chargeNativePolicyBudget(s.enrolled.budget, rows, reads)
}
