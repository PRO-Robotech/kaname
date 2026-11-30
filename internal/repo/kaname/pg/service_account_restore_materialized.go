// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/resourceeffect"
	"github.com/jackc/pgx/v5"
)

type serviceAccountRestoreMaterialized struct {
	carriers []serviceAccountMaterializedCarrier
	facts    []serviceAccountMaterializedSource
}

type serviceAccountMaterializedCarrier struct {
	binding        domain.AccessBindingID
	subject, state string
	account        domain.AccountID
}

type serviceAccountMaterializedSource struct {
	binding                          domain.AccessBindingID
	subject, objectType, objectID    string
	relation, ledgerState, factState string
	account                          domain.AccountID
	conditioned, bindingLevel        bool
}

// The ordinary fact arm has no binding status or expiry predicate. This
// typed, indexed recipient lookup also captures inactive binding parents.
// The binding subject set covers every recipient by DB constraint.
const serviceAccountRestoreCarriersSQL = `SELECT s.binding_id,coalesce(b.state,''),coalesce(b.account,'')
 FROM (SELECT recipient.binding_id FROM ONLY kaname.access_binding_subjects recipient WHERE recipient.subject_type=$1 AND recipient.subject_id=$2 LIMIT $3) s
 LEFT JOIN LATERAL (
   SELECT jsonb_build_array(binding_row.xmin::text,binding_row.ctid::text)::text state,
          kaname.authority_protocol_row_account('access_bindings',to_jsonb(binding_row)) account
   FROM ONLY kaname.access_bindings binding_row WHERE binding_row.id=s.binding_id OFFSET 0
 ) b ON true`

// The binding prefix bounds the search to its own ledger. The literal FGA
// recipient excludes structure, classes and every other subject of the binding.
const serviceAccountRestoreLedgerSQL = `SELECT jsonb_build_array(l.xmin::text,l.ctid::text)::text,to_jsonb(l)::text
 FROM ONLY kaname.access_binding_emitted_tuples l WHERE l.binding_id=$1 AND l.fga_user=$2 LIMIT $3`

// Each requested coordinate is already parsed in Go. Probe relation_fact by
// its full primary key and preserve absence as part of the held observation.
const serviceAccountRestoreFactsSQL = `SELECT q.ord,coalesce(f.state,''),
 CASE WHEN f.state IS NOT NULL THEN coalesce(kaname.authority_policy_object_account(q.typ,q.id),'') ELSE '' END,
 coalesce(f.conditioned,false)
 FROM unnest($1::text[],$2::text[],$3::text[],$4::text[]) WITH ORDINALITY q(typ,id,relation,subject,ord)
 LEFT JOIN LATERAL (
   SELECT jsonb_build_array(r.xmin::text,r.ctid::text)::text state,
          (r.condition_name<>'' OR r.condition_params<>'{}'::jsonb) conditioned
   FROM ONLY kaname.relation_fact r
   WHERE r.object_type=q.typ AND r.object_id=q.id AND r.relation=q.relation AND r.subject=q.subject
   OFFSET 0
 ) f ON true`

func captureServiceAccountRestoreMaterialized(ctx context.Context, tx pgx.Tx, target domain.Subject, groups []domain.Group,
	budget *relverdict.AdministrativeReadBudget,
) (serviceAccountRestoreMaterialized, error) {
	if target.Type != domain.SubjectTypeServiceAccount {
		return serviceAccountRestoreMaterialized{}, kaname.ErrSourceUnconfirmed
	}
	return captureNamedRestoreMaterialized(ctx, tx, target, groups, budget)
}

func captureNamedRestoreMaterialized(ctx context.Context, tx pgx.Tx, target domain.Subject, groups []domain.Group,
	budget *relverdict.AdministrativeReadBudget,
) (serviceAccountRestoreMaterialized, error) {
	var out serviceAccountRestoreMaterialized
	if tx == nil || budget == nil || target.Validate() != nil || target.ID == "*" ||
		(target.Type != domain.SubjectTypeUser && target.Type != domain.SubjectTypeServiceAccount) {
		return out, kaname.ErrSourceUnconfirmed
	}
	recipients := []domain.Subject{target}
	for _, group := range groups {
		recipients = append(recipients, domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(group.ID)})
	}
	for _, recipient := range recipients {
		carriers, err := readServiceAccountRestoreCarriers(ctx, tx, recipient, budget)
		if err != nil {
			return serviceAccountRestoreMaterialized{}, err
		}
		out.carriers = append(out.carriers, carriers...)
	}
	slices.SortFunc(out.carriers, func(a, b serviceAccountMaterializedCarrier) int {
		if n := cmp.Compare(a.binding, b.binding); n != 0 {
			return n
		}
		return cmp.Compare(a.subject, b.subject)
	})
	remainingBytes := granteffect.MaxInputBytes
	for _, carrier := range out.carriers {
		ledger, err := readServiceAccountRestoreLedger(ctx, tx, carrier.binding, carrier.subject, budget, &remainingBytes)
		if err != nil {
			return serviceAccountRestoreMaterialized{}, err
		}
		_, tuples, err := resourceBindingDiffCoordinates(string(carrier.binding), nil, ledger)
		if err != nil {
			return serviceAccountRestoreMaterialized{}, err
		}
		for i, row := range tuples {
			typ, objectID, ok := resourceFoldCoordinate(row.Tuple.Object)
			if !ok || row.Tuple.User != carrier.subject || !nativeQuestionToken(row.Tuple.Relation) {
				return serviceAccountRestoreMaterialized{}, kaname.ErrSourceUnconfirmed
			}
			out.facts = append(out.facts, serviceAccountMaterializedSource{
				binding: carrier.binding, subject: carrier.subject, objectType: typ, objectID: objectID, relation: row.Tuple.Relation,
				ledgerState: ledger[i].state, bindingLevel: row.Member == (reconcile.MemberCoord{}),
			})
		}
	}
	// Ledger reads use LIMIT before sorting, so a large predicate cannot force
	// a full server sort. The physical row stamp is unique in this table.
	slices.SortFunc(out.facts, func(a, b serviceAccountMaterializedSource) int {
		return cmp.Compare(a.ledgerState, b.ledgerState)
	})
	for page := range slices.Chunk(out.facts, kaname.MaxCanonicalSourcePage) {
		if err := readServiceAccountRestoreFacts(ctx, tx, page, budget); err != nil {
			return serviceAccountRestoreMaterialized{}, err
		}
	}
	return out, ctx.Err()
}

func readServiceAccountRestoreCarriers(ctx context.Context, tx pgx.Tx, recipient domain.Subject,
	budget *relverdict.AdministrativeReadBudget,
) ([]serviceAccountMaterializedCarrier, error) {
	if !nativeQuestionToken(string(recipient.ID)) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	left := budget.RemainingRows() / 2
	if left == 0 {
		return nil, kaname.ErrSourceReadLimit
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, serviceAccountRestoreCarriersSQL, recipient.Type, recipient.ID, left+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	subject := domain.FGASubjectRef(string(recipient.Type), string(recipient.ID))
	var out []serviceAccountMaterializedCarrier
	for rows.Next() {
		if err = chargeNativePolicyBudget(budget, 2, 0); err != nil {
			return nil, err
		}
		row := serviceAccountMaterializedCarrier{subject: subject}
		if err = rows.Scan(&row.binding, &row.state, &row.account); err != nil {
			return nil, err
		}
		if !nativeQuestionToken(string(row.binding)) || row.state == "" ||
			(row.account != "" && !nativeQuestionToken(string(row.account))) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func readServiceAccountRestoreLedger(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID, subject string,
	budget *relverdict.AdministrativeReadBudget, remainingBytes *int,
) ([]resourceSourceRow, error) {
	left := budget.RemainingRows()
	if left == 0 {
		return nil, kaname.ErrSourceReadLimit
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, serviceAccountRestoreLedgerSQL, id, subject, left+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []resourceSourceRow
	for rows.Next() {
		if err = chargeNativePolicyBudget(budget, 1, 0); err != nil {
			return nil, err
		}
		var state, value string
		if err = rows.Scan(&state, &value); err != nil {
			return nil, err
		}
		size := len(state) + len(value)
		if size > *remainingBytes {
			return nil, kaname.ErrSourceReadLimit
		}
		*remainingBytes -= size
		out = append(out, resourceSourceRow{state: state, value: json.RawMessage(value)})
	}
	return out, rows.Err()
}

func readServiceAccountRestoreFacts(ctx context.Context, tx pgx.Tx, page []serviceAccountMaterializedSource,
	budget *relverdict.AdministrativeReadBudget,
) error {
	if err := chargeNativePolicyBudget(budget, len(page), 1); err != nil {
		return err
	}
	types, ids := make([]string, len(page)), make([]string, len(page))
	relations, subjects := make([]string, len(page)), make([]string, len(page))
	for i, row := range page {
		types[i], ids[i], relations[i], subjects[i] = row.objectType, row.objectID, row.relation, row.subject
	}
	rows, err := tx.Query(ctx, serviceAccountRestoreFactsSQL, types, ids, relations, subjects)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := make([]bool, len(page))
	for rows.Next() {
		var ord int
		var state, account string
		var conditioned bool
		if err = rows.Scan(&ord, &state, &account, &conditioned); err != nil {
			return err
		}
		if ord < 1 || ord > len(page) || seen[ord-1] || (account != "" && !nativeQuestionToken(account)) {
			return kaname.ErrSourceUnconfirmed
		}
		seen[ord-1] = true
		row := &page[ord-1]
		row.factState, row.account, row.conditioned = state, domain.AccountID(account), conditioned
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if slices.Contains(seen, false) {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (s serviceAccountRestoreMaterialized) addScope(plan *policyPlan) {
	// An unpartitioned ledger parent requires a GLOBAL writer. The shared
	// cluster fence already excludes that writer during an account decision.
	for _, carrier := range s.carriers {
		plan.add(string(carrier.account), "", false)
	}
	for _, row := range s.facts {
		if row.factState != "" {
			plan.add(string(row.account), "", row.needsGlobal())
		}
	}
}

func (s serviceAccountMaterializedSource) needsGlobal() bool {
	// A user object may be visible through memberships in several accounts.
	return s.objectType == "iam_user" || (s.account == "" && s.objectType != "cluster")
}

// Resolve the exact model name of a published mirror type from the same live
// catalog that the binding producer uses to derive its tuples.
func serviceAccountRestoreMirrorDotted(resources []catalog.ResourceRow, objectType string) (string, bool) {
	var dotted string
	for _, resource := range resources {
		if resource.ObjectType != objectType {
			continue
		}
		if dotted != "" {
			return "", false
		}
		dotted = resource.Module + "." + resource.Resource
	}
	if dotted == "" || domain.FeedSourceForType(dotted) != domain.FeedMirror {
		return "", false
	}
	return dotted, true
}

func serviceAccountRestoreProjectProduces(ctx context.Context, store *reconcileStore, bs reconcile.BindingScope, project domain.MirrorObject,
	tuple domain.MembershipTuple, protected bool, budget *relverdict.AdministrativeReadBudget,
) (bool, error) {
	graph, err := serviceAccountRestoreProjectGraph(ctx, store, project, protected, budget)
	if err != nil {
		return false, err
	}
	return serviceAccountRestoreProjectTuple(store.cat, bs, project, graph, tuple)
}

// The caller holds the native project's account. Reuse the staged binding's
// edge validation and owner projection on the current held transaction.
func serviceAccountRestoreProjectGraph(ctx context.Context, store *reconcileStore, project domain.MirrorObject,
	protected bool, budget *relverdict.AdministrativeReadBudget,
) (resourceeffect.ProjectGraphProjection, error) {
	const projectType, accountType = domain.ScopeTypeProjectDotted, domain.ScopeTypeAccountDotted
	var graph resourceeffect.ProjectGraphProjection
	if len(project.ParentAccountIDs) != 1 {
		return graph, kaname.ErrSourceUnconfirmed
	}
	if err := budget.Charge(1, 1); err != nil {
		return graph, err
	}
	child, present, err := store.GetMirrorObject(ctx, projectType, project.ObjectID)
	if err != nil {
		return graph, err
	}
	if !present {
		graph.ConfirmedAbsent = domain.ResourceRef{Type: projectType, ID: project.ObjectID}
		return graph, ctx.Err()
	}
	graph.Object = &child
	childModel, childKnown := store.cat.FGAObjectType(projectType)
	ownerModel, ownerKnown := store.cat.FGAObjectType(accountType)
	if !childKnown || !ownerKnown {
		return graph, ctx.Err()
	}
	rows, err := readResourceSourceRows(ctx, store.tx, resourceSourceKey{kind: resourceSourceParentEdges, typ: childModel, id: project.ObjectID}, budget, nil)
	if err != nil {
		return graph, err
	}
	edges, err := resourceDecodeRows[resourceObjectParentEdge](rows)
	if err != nil {
		return graph, err
	}
	owners, err := projectGraphAccountIDs(edges, ownerModel)
	if err != nil || !slices.Contains(owners, project.ParentAccountIDs[0]) {
		return graph, err
	}
	if err = budget.Charge(1, 1); err != nil {
		return graph, err
	}
	owner, present, err := store.GetIAMDirectObject(ctx, accountType, project.ParentAccountIDs[0])
	if err != nil || !present {
		return graph, err
	}
	graph.Ancestors = []domain.MirrorObject{owner}
	if err = retainBindingProjectOwner(project, &graph); err != nil {
		return graph, err
	}
	if protected {
		return graph, verifyBindingProjectOwnerEdge(project, graph, childModel, ownerModel, rows)
	}
	return graph, ctx.Err()
}

func serviceAccountRestoreProjectTuple(facts *catalog.Facts, bs reconcile.BindingScope, project domain.MirrorObject,
	graph resourceeffect.ProjectGraphProjection, tuple domain.MembershipTuple,
) (bool, error) {
	if !project.IsContainedIn(bs.Scope) {
		return false, nil
	}
	desired, err := resourceeffect.CompileProjectObjectDesired(facts, resourceEffectBinding(bs), project, graph)
	if err != nil {
		return false, err
	}
	for _, member := range desired {
		if slices.Contains(member.Tuples, tuple) {
			return true, nil
		}
	}
	return false, nil
}

func (s serviceAccountRestoreMaterialized) recheck(ctx context.Context, w *authorityWriteTx, target domain.Subject, groups []domain.Group,
	budget *relverdict.AdministrativeReadBudget,
) error {
	// Ledger-only writes are serialized by the emitting binding's account
	// authority fence (or GLOBAL). relation_fact also bumps the recipient/scope
	// policy epochs. Compare the full literal ledger, including absent facts.
	actual, err := captureServiceAccountRestoreMaterialized(ctx, w.tx, target, groups, budget)
	if err != nil {
		return err
	}
	if !slices.Equal(s.carriers, actual.carriers) || !slices.Equal(s.facts, actual.facts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	for _, carrier := range s.carriers {
		if err := w.canonicalCoverage(carrier.account); err != nil {
			return err
		}
	}
	return nil
}

func (s serviceAccountRestoreMaterialized) validate(ctx context.Context, w *authorityWriteTx, bundle *granteffect.Bundle,
	budget *relverdict.AdministrativeReadBudget,
) error {
	type proofKey struct {
		binding                         domain.AccessBindingID
		objectType, objectID, rel, user string
	}
	seen := make(map[proofKey]bool)
	sources := &nativeAdministrativeSources{w: w, bundle: bundle, restoreMaterialized: true}
	for _, row := range s.facts {
		if row.factState == "" {
			continue
		}
		if row.conditioned || (row.needsGlobal() && w.fence.mode != kaname.AuthorityFenceGlobal) {
			return kaname.ErrSourceUnconfirmed
		}
		if err := w.canonicalCoverage(row.account); err != nil {
			return err
		}
		key := proofKey{row.binding, row.objectType, row.objectID, row.relation, row.subject}
		if seen[key] {
			continue
		}
		seen[key] = true
		fact := relverdict.AdministrativeFact{ObjectType: row.objectType, ObjectID: row.objectID, Relation: row.relation, Subject: row.subject}
		live, err := sources.bindingProduces(ctx, row.binding, fact, budget)
		switch {
		case errors.Is(err, relverdict.ErrAdministrativeSourceLimit):
			return kaname.ErrSourceReadLimit
		case errors.Is(err, relverdict.ErrAdministrativeSourceUnconfirmed):
			return kaname.ErrSourceUnconfirmed
		case err != nil:
			return err
		case !live:
			return kaname.ErrSourceUnconfirmed
		}
	}
	return ctx.Err()
}
