// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// folded confirms the exact stored tuple. Multiple holders may share it.
// The final decision still has to evaluate expiry and cover every other holder.
type initialRegistrationClusterAdmin struct {
	source    granteffect.Direct
	expiresAt *time.Time
	folded    bool
	effects   granteffect.Set
}

func (c *initialRegistrationCapture) clusterAdminSources(ctx context.Context, work *granteffect.ProofBudget) ([]initialRegistrationClusterAdmin, map[domain.Subject]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	grants, haveGrants := c.source.entries[resourceSourceKey{kind: resourceSourceClusterFactHolders, typ: "cluster", id: domain.ClusterSingletonID}]
	facts, haveFacts := c.source.entries[resourceSourceKey{kind: resourceSourcePointerFacts, typ: "cluster", id: domain.ClusterSingletonID}]
	if !haveGrants || !haveFacts {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	if len(grants) >= granteffect.MaxEffects || !work.Charge(1+len(facts)+len(grants)) {
		return nil, nil, kaname.ErrSourceReadLimit
	}
	folded := make(map[domain.Subject]bool)
	for _, row := range facts {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var f initialRegistrationFact
		if json.Unmarshal(row.value, &f) != nil || f.ObjectType != "cluster" || f.ObjectID != domain.ClusterSingletonID || f.Relation == "" {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		if f.Relation != "system_admin" {
			continue
		}
		typ, id, ok := strings.Cut(f.Subject, ":")
		subject := domain.Subject{Type: domain.SubjectType(typ), ID: domain.SubjectID(id)}
		if !ok || domain.GrantSubjectType(typ).Validate() != nil || subject.Validate() != nil || !nativeQuestionToken(id) ||
			f.Condition == nil || *f.Condition != "" || f.Params == nil || len(f.Params) != 0 || folded[subject] {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		if len(folded) >= granteffect.MaxEffects {
			return nil, nil, kaname.ErrSourceReadLimit
		}
		folded[subject] = true
	}

	seenIDs := make(map[domain.ClusterAdminGrantID]bool, len(grants))
	seenSubjects := make(map[domain.SubjectID]bool, len(grants))
	out := make([]initialRegistrationClusterAdmin, 0, len(grants))
	for _, row := range grants {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var g struct {
			ID           domain.ClusterAdminGrantID `json:"id"`
			ClusterID    string                     `json:"cluster_id"`
			SubjectType  domain.GrantSubjectType    `json:"subject_type"`
			SubjectID    domain.SubjectID           `json:"subject_id"`
			GrantedBy    string                     `json:"granted_by"`
			GrantedAt    time.Time                  `json:"granted_at"`
			GrantedUntil json.RawMessage            `json:"granted_until"`
		}
		if json.Unmarshal(row.value, &g) != nil {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		subject := domain.Subject{Type: domain.SubjectType(g.SubjectType), ID: g.SubjectID}
		var expiry *time.Time
		// Unmarshal rejects a missing key and PostgreSQL infinity. Explicit
		// JSON null is the permanent grant supported by the canonical reader.
		if g.ID.Validate() != nil || g.ClusterID != domain.ClusterSingletonID || g.SubjectType.Validate() != nil ||
			subject.Validate() != nil || !nativeQuestionToken(string(g.SubjectID)) || g.GrantedBy == "" || len(g.GrantedBy) > 64 ||
			g.GrantedAt.IsZero() || json.Unmarshal(g.GrantedUntil, &expiry) != nil || (expiry != nil && !expiry.After(g.GrantedAt)) ||
			seenIDs[g.ID] || seenSubjects[g.SubjectID] {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		seenIDs[g.ID], seenSubjects[g.SubjectID] = true, true
		out = append(out, initialRegistrationClusterAdmin{
			source: granteffect.Direct{
				SourceID:   string(kaname.CanonicalClusterAdmin) + ":" + string(g.ID),
				ObjectType: "cluster", ObjectID: g.ClusterID, Relation: "system_admin", Recipient: subject,
			},
			expiresAt: expiry, folded: folded[subject],
		})
		delete(folded, subject)
	}
	// Remaining system_admin facts need separate provenance. A folded fact
	// alone cannot create a canonical grant or disappear from the final proof.
	if 1+len(out)+len(folded) > granteffect.MaxEffects {
		return nil, nil, kaname.ErrSourceReadLimit
	}
	return out, folded, nil
}
