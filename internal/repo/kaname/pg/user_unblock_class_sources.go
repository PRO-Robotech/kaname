// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type userUnblockClassSources struct {
	bindings []grantsource.BindingSource
	leaves   []restoreStandingFact
	roles    map[domain.RoleID]restoreRoleProjection
	captured bool
}

// Materialized leaves have their own lookup. A stale binding ledger, a
// publication waiting for folding, or a direct row without a binding is
// still an input to the shared-class proof.
const userUnblockClassLeavesSQL = `
 SELECT object_type,object_id,relation,subject,condition_name<>'' OR condition_params<>'{}'::jsonb
   FROM ONLY kaname.relation_fact WHERE subject=ANY($1::text[])
 UNION ALL
 SELECT split_part(object,':',1),substr(object,strpos(object,':')+1),relation,fga_user,false
   FROM ONLY kaname.access_binding_emitted_tuples WHERE fga_user=ANY($1::text[])
 UNION ALL
 SELECT object_type,object_id,$2,$3,false FROM ONLY kaname.public_read_publication WHERE published
 LIMIT $4`

func captureUserUnblockClasses(ctx context.Context, w *semanticAuthorityWriteTx, reader *serviceAccountRestoreReader,
	cutoff time.Time, budget *relverdict.AdministrativeReadBudget,
) (userUnblockClassSources, error) {
	var out userUnblockClassSources
	if err := chargeNativePolicyBudget(budget, 4, 1); err != nil {
		return out, err
	}
	var wildcard bool
	if err := w.tx.QueryRow(ctx, `
 SELECT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE subject=$1)
     OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE fga_user=$1)
     OR EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE subject_type='user' AND subject_id='*')
     OR EXISTS(SELECT FROM ONLY kaname.access_binding_subjects WHERE subject_type='user' AND subject_id='*')`,
		domain.LegacyPublicWildcardWord).Scan(&wildcard); err != nil {
		return out, err
	}
	if wildcard {
		// The current native forms never use the legacy wildcard speaker.
		// Its persisted replacement is the typed authenticated class.
		return out, kaname.ErrSourceUnconfirmed
	}

	var err error
	out.bindings, err = grantsource.CaptureUserUnblockClassBindings(ctx, reader, cutoff)
	if err != nil {
		return out, err
	}
	out.roles, err = captureRestoreProjections(ctx, w, out.bindings, cutoff)
	if err != nil {
		return out, err
	}
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return out, err
	}
	rows, err := w.tx.Query(ctx, userUnblockClassLeavesSQL, []string{domain.SpeakerAuthenticated, domain.SpeakerAnonymous},
		domain.PublicationRelation, domain.PublicationSubject, budget.RemainingRows()+1)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	seen := make(map[restoreStandingFact]bool)
	for rows.Next() {
		if err = chargeNativePolicyBudget(budget, 1, 0); err != nil {
			return out, err
		}
		var f restoreStandingFact
		var conditioned bool
		if err = rows.Scan(&f.objectType, &f.objectID, &f.relation, &f.subject, &conditioned); err != nil {
			return out, err
		}
		if conditioned || !nativeQuestionToken(f.objectType) || !nativeQuestionToken(f.objectID) || !nativeQuestionToken(f.relation) {
			return out, kaname.ErrSourceUnconfirmed
		}
		if !seen[f] {
			out.leaves = append(out.leaves, f)
			seen[f] = true
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	out.captured = true
	return out, ctx.Err()
}

func (s userUnblockClassSources) verify(ctx context.Context, bundle *granteffect.Bundle, actor, target domain.Subject,
	at time.Time, work *granteffect.ProofBudget,
) error {
	// Native determines which class sources to consult once per verified named
	// speaker. Fact inputs are identical, and its class binding arm can
	// emit get/list only. Creator selectors require a service-account
	// binding recipient, which is different from a class speaker.
	cohort := []string{domain.SpeakerAuthenticated, domain.SpeakerAnonymous}
	if !s.captured || !slices.Equal(domain.SpeakerClasses(subjectPolicyKey(actor)), cohort) ||
		!slices.Equal(domain.SpeakerClasses(subjectPolicyKey(target)), cohort) || at.IsZero() || work == nil {
		return kaname.ErrSourceUnconfirmed
	}
	for _, source := range s.bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := source.Binding
		if b.ExpiresAt != nil && !b.ExpiresAt.After(at) {
			continue
		}
		if source.Role != nil {
			p, found := s.roles[b.RoleID]
			if !found || p.err != nil {
				return kaname.ErrSourceUnconfirmed
			}
		}
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		effect, err := sharedClassBindingEffect(bundle, source, scope, work)
		if err != nil {
			return err
		}
		if err = requireSharedClassReads(bundle, effect, work); err != nil {
			return err
		}
	}
	for _, row := range s.leaves {
		if err := ctx.Err(); err != nil {
			return err
		}
		class := domain.Subject{
			Type: domain.SubjectTypeSystemClass, ID: domain.SubjectID(strings.TrimPrefix(row.subject, "system_class:")),
		}
		if !slices.Contains(cohort, row.subject) || class.Validate() != nil {
			return kaname.ErrSourceUnconfirmed
		}
		set := bundle.CompileDirect(granteffect.Direct{
			SourceID: row.objectType + ":" + row.objectID + ":" + row.relation, ObjectType: row.objectType, ObjectID: row.objectID,
			Relation: row.relation, Recipient: class,
		})
		if err := requireSharedClassReads(bundle, set, work); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func sharedClassBindingEffect(bundle *granteffect.Bundle, src grantsource.BindingSource, scope domain.ScopeAnchor,
	work *granteffect.ProofBudget,
) (granteffect.Set, error) {
	b := src.Binding
	if !src.Recipient.IsSystemClass() || src.Recipient.Validate() != nil {
		return granteffect.Set{}, kaname.ErrSourceUnconfirmed
	}
	if src.Role == nil {
		if !b.System || b.RoleID != "" || b.GrantedRelation == "" || len(b.Target.Resources) != 0 {
			return granteffect.Set{}, kaname.ErrSourceUnconfirmed
		}
		return bundle.CompileDirect(granteffect.Direct{
			SourceID: string(b.ID), ObjectType: scope.Type, ObjectID: scope.ID,
			Relation: b.GrantedRelation, Recipient: src.Recipient,
		}), nil
	}
	if !work.Charge(1 + len(src.Role.Rules) + len(b.Subjects)) {
		return granteffect.Set{}, kaname.ErrSourceReadLimit
	}
	return bundle.Compile(granteffect.Binding{
		SourceID: string(b.ID), Role: *src.Role, Scope: scope, Target: b.Target,
		Recipient: src.Recipient, Subjects: b.Subjects, CapabilityVersion: src.CapabilityVersion,
	}), nil
}

func requireSharedClassReads(bundle *granteffect.Bundle, set granteffect.Set, work *granteffect.ProofBudget) error {
	if !set.Complete() || set.Identity() != bundle.Identity() {
		return kaname.ErrSourceUnconfirmed
	}
	n, _, steps := set.Cost()
	if !work.Charge(n + steps) {
		return kaname.ErrSourceReadLimit
	}
	for _, effect := range set.Effects() {
		if effect.Kind != granteffect.Use || effect.Condition != (granteffect.Condition{}) {
			return kaname.ErrSourceUnconfirmed
		}
		switch effect.Action.Kind {
		case grantcoverage.Verb:
			if !domain.IsClassReadVerb(effect.Action.Name) {
				return kaname.ErrSourceUnconfirmed
			}
		case grantcoverage.Relation:
			switch effect.Action.Name {
			case "viewer", "system_viewer", "public_reader":
			default:
				return kaname.ErrSourceUnconfirmed
			}
		default:
			return kaname.ErrSourceUnconfirmed
		}
		for _, c := range effect.Constraints {
			if c.Region.Creator.Kind != grantcoverage.AnyCreator {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	return nil
}
