// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// membershipResumeIssuer reads the operator's current authority on the held
// transaction. It keeps the caller's question boundary, projections and read
// budget, while excluding inactive paths from the positive source census.
type membershipResumeIssuer struct {
	*plannedSemanticWriteTx
	at     time.Time
	paths  map[domain.ScopeAnchor]membershipResumeIssuerPath
	groups map[domain.GroupID]bool
}

type membershipResumeIssuerPath struct {
	active            bool
	membershipAllowed bool
}

// MembershipResumeIssuer is the issuer part of grantpolicy's signed decision
// port. The enclosing writer also supplies the held effects of the target.
func (w *plannedSemanticWriteTx) MembershipResumeIssuer(ctx context.Context, actor domain.Subject, at time.Time) (kaname.SemanticAuthorityWriter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w == nil || w.semanticAuthorityWriteTx == nil || w.authorityWriteTx == nil || !w.validActor(actor) || w.actor != actor ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) || actor.ID == "*" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	view := &membershipResumeIssuer{plannedSemanticWriteTx: w, at: at,
		paths: make(map[domain.ScopeAnchor]membershipResumeIssuerPath), groups: make(map[domain.GroupID]bool)}
	if !view.holdsDecision() || w.bundle.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return view, nil
}

func (w *membershipResumeIssuer) holdsDecision() bool {
	if w == nil || w.plannedSemanticWriteTx == nil || w.semanticAuthorityWriteTx == nil ||
		w.authorityWriteTx == nil || w.writeTx == nil || w.closed || w.tx == nil || w.at.IsZero() {
		return false
	}
	return w.nativeDeclared && w.checker != nil && w.nativeRead != nil && w.nativeRead.global &&
		w.nativeRead.boundary != nil && w.nativeRead.boundary.bundle == w.bundle && w.nativeRead.budget != nil &&
		w.producerBudget == w.nativeRead.budget && w.producerCaptures == nil && w.population != nil &&
		w.population.valid() && w.fence.mode == kaname.AuthorityFenceGlobal && w.fence.decisionAt.Equal(w.at)
}

func (w *membershipResumeIssuer) SemanticRelationChecker() kaname.RelationChecker {
	return membershipResumeIssuerChecker{w}
}

type membershipResumeIssuerChecker struct{ issuer *membershipResumeIssuer }

func (c membershipResumeIssuerChecker) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	w := c.issuer
	if !w.holdsDecision() || subject != subjectPolicyKey(w.actor) {
		return false, kaname.ErrSourceUnconfirmed
	}
	if err := w.nativeRead.boundary.requireQuestion(w.bundle, subject, relation, object); err != nil {
		return false, err
	}
	scope, err := membershipResumeIssuerQuestionScope(relation, object)
	if err != nil {
		return false, err
	}
	path, err := w.scopePath(ctx, scope)
	if err != nil || !path.active {
		return false, err
	}
	// Native verdicts already apply the operator's membership restriction to
	// each source, including group expansion. An independent platform path
	// can still authorize a question on an active tenant account.
	return w.plannedSemanticWriteTx.SemanticRelationChecker().Check(ctx, subject, relation, object)
}

func membershipResumeIssuerQuestionScope(relation, object string) (domain.ScopeAnchor, error) {
	typ, id, ok := strings.Cut(object, ":")
	if !ok {
		return domain.ScopeAnchor{}, kaname.ErrSourceUnconfirmed
	}
	if domain.IsScopeAnchorKind(typ) {
		return domain.ScopeAnchor{Type: typ, ID: id}, nil
	}
	coordinate, err := grantcapability.Decode(grantcapability.Reference{ObjectType: typ, ObjectID: id, Relation: relation})
	if err != nil {
		return domain.ScopeAnchor{}, kaname.ErrSourceUnconfirmed
	}
	return coordinate.Anchor, nil
}

func membershipResumeIssuerAccount(id domain.AccountID) domain.ScopeAnchor {
	return domain.ScopeAnchor{Type: "account", ID: string(id)}
}

func (w *membershipResumeIssuer) scopePath(ctx context.Context, scope domain.ScopeAnchor) (membershipResumeIssuerPath, error) {
	if err := w.loadPaths(ctx, []domain.ScopeAnchor{scope}); err != nil {
		return membershipResumeIssuerPath{}, err
	}
	return w.paths[scope], nil
}

// Only account/project/cluster are scope anchors for current issuer grants.
// The query resolves projects to their own account, never the actor's home.
// NULL or inactive ownership produces no tenant witness.
const membershipResumeIssuerPathsSQL = `
SELECT q.kind,q.id,
       CASE WHEN q.kind='cluster' THEN
           EXISTS (SELECT FROM ONLY kaname.clusters c WHERE c.id=q.id)
       ELSE a.account_id IS NOT NULL END,
       CASE WHEN $3='user' AND a.account_id IS NOT NULL THEN
           kaname.membership_access_allowed(a.account_id,$4)
       ELSE true END
  FROM unnest($1::text[],$2::text[]) q(kind,id)
  LEFT JOIN ONLY kaname.projects p ON q.kind='project' AND p.id=q.id
  LEFT JOIN kaname.active_account_ids a ON a.account_id =
      CASE q.kind WHEN 'account' THEN q.id WHEN 'project' THEN p.account_id END`

func (w *membershipResumeIssuer) loadPaths(ctx context.Context, scopes []domain.ScopeAnchor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.holdsDecision() {
		return kaname.ErrSourceUnconfirmed
	}
	types, ids := make([]string, 0, len(scopes)), make([]string, 0, len(scopes))
	pending := make(map[domain.ScopeAnchor]bool)
	for _, scope := range scopes {
		if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
			return kaname.ErrCanonicalSourceInvalid
		}
		if _, loaded := w.paths[scope]; loaded || pending[scope] {
			continue
		}
		pending[scope] = true
		types, ids = append(types, scope.Type), append(ids, scope.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	if err := w.ChargeSourceRead(kaname.SourceReadCost{Rows: 4 * len(ids), Reads: 1}); err != nil {
		return err
	}
	rows, err := w.tx.Query(ctx, membershipResumeIssuerPathsSQL, types, ids, w.actor.Type, w.actor.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var anchor domain.ScopeAnchor
		var path membershipResumeIssuerPath
		if err := rows.Scan(&anchor.Type, &anchor.ID, &path.active, &path.membershipAllowed); err != nil {
			return err
		}
		if !pending[anchor] {
			return kaname.ErrSourceUnconfirmed
		}
		delete(pending, anchor)
		w.paths[anchor] = path
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(pending) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	return ctx.Err()
}

var _ kaname.SemanticSourceReader = (*membershipResumeIssuer)(nil)
