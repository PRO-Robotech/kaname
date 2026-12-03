// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestFullServiceAccountEnableRejectsUnexplainedStandingFact(t *testing.T) {
	for _, tc := range []struct {
		name        string
		carrier     domain.SubjectType
		groupSuffix string
	}{
		{name: "direct"},
		{name: "group_object", carrier: domain.SubjectTypeGroup},
		{name: "group_userset", carrier: domain.SubjectTypeGroup, groupSuffix: "#member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := prepareSAStateFixtureWithCarrier(t, false, false, true, tc.carrier)
			subject := domain.FGASubjectRef(string(domain.SubjectTypeServiceAccount), string(w.sa.ID))
			if tc.carrier == domain.SubjectTypeGroup {
				var id string
				require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT subject_id FROM ONLY kaname.access_bindings WHERE id=$1`,
					w.selfBinding).Scan(&id))
				subject = "group:" + id + tc.groupSuffix
			}
			// Model an older materialization without a canonical producer. The
			// fixture's current optional group carrier covers only update.
			tx, err := w.r.admin.Begin(w.r.ctx)
			require.NoError(t, err)
			intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityBinding, Bundle: w.r.bundle,
				Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
			require.NoError(t, policyFixtureApply(w.r.ctx, tx, intent, `INSERT INTO kaname.relation_fact
 (object_type,object_id,relation,subject) VALUES('iam_service_account',$1,'admin',$2)`, w.sa.ID, subject))

			w.activate(t)
			ctx := declarerCtx(w.r.ctx, w.clusterAdmin)
			op, err := w.execute(ctx, false)
			require.NoError(t, err)
			require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, op.ID).Error)
			require.False(t, saStateEnabled(t, w))
			before := saStateSnapshot(t, w)
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.clusterAdmin)}
			writer, err := w.factory.ServiceAccountStateWriter(ctx, w.sa.ID, true, actor)
			defer policyFixtureRollback(writer)
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, writer)
			require.Equal(t, before, saStateSnapshot(t, w))
		})
	}
}
