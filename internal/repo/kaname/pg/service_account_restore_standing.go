// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type restoreStandingFact struct {
	objectType, objectID, relation, subject string
}

// Native checks consult relation_fact directly. A confirmed binding ledger
// and owner receipts do not establish that every materialized fact came from
// them. Inspect the exact speakers under the held global writer fence, which
// also excludes additions in accounts absent from the discovery snapshot.
func (s *serviceAccountRestoreSnapshot) validateStandingFacts(ctx context.Context, w *authorityWriteTx, clusterAdmin bool,
	budget *relverdict.AdministrativeReadBudget,
) error {
	if w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	target := domain.FGASubjectRef(string(s.target.Type), string(s.target.ID))
	speakers := []string{target}
	confirmed := make(map[restoreStandingFact]struct{})
	for _, group := range s.population.Groups {
		bare := "group:" + string(group.ID)
		// Both spellings occur in the native speaker set.
		speakers = append(speakers, bare, bare+"#member")
		confirmed[restoreStandingFact{"group", string(group.ID), "member", target}] = struct{}{}
	}
	for _, fact := range s.materialized.facts {
		// validate checked the held physical row and its current producer.
		if fact.factState != "" {
			confirmed[restoreStandingFact{fact.objectType, fact.objectID, fact.relation, fact.subject}] = struct{}{}
		}
	}
	for _, source := range s.owned {
		r := source.Receipt
		confirmed[restoreStandingFact{r.ObjectType, r.ObjectID, r.Relation, target}] = struct{}{}
	}
	if clusterAdmin {
		confirmed[restoreStandingFact{"cluster", domain.ClusterSingletonID, "system_admin", target}] = struct{}{}
	}
	return readRestoreStandingFacts(ctx, w.tx, speakers, budget, func(fact restoreStandingFact) error {
		if _, ok := confirmed[fact]; !ok {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	})
}

func readRestoreStandingFacts(ctx context.Context, tx pgx.Tx, speakers []string, budget *relverdict.AdministrativeReadBudget,
	observe func(restoreStandingFact) error,
) error {
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT object_type,object_id,relation,subject,
       condition_name<>'' OR condition_params<>'{}'::jsonb
 FROM ONLY kaname.relation_fact WHERE subject=ANY($1::text[]) LIMIT $2`, speakers, budget.RemainingRows()+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := chargeNativePolicyBudget(budget, 1, 0); err != nil {
			return err
		}
		var fact restoreStandingFact
		var conditioned bool
		if err := rows.Scan(&fact.objectType, &fact.objectID, &fact.relation, &fact.subject, &conditioned); err != nil {
			return err
		}
		if conditioned {
			return kaname.ErrSourceUnconfirmed
		}
		if err = observe(fact); err != nil {
			return err
		}
	}
	return rows.Err()
}
