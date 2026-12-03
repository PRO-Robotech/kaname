// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestFullServiceAccountEnableRejectsRetainedBindingFact(t *testing.T) {
	for _, tc := range []struct {
		name      string
		recipient domain.SubjectType
		status    domain.AccessBindingStatus
		expired   bool
		retained  bool
	}{
		{"service_account/active", domain.SubjectTypeServiceAccount, domain.AccessBindingStatusActive, false, true},
		{"service_account/expired", domain.SubjectTypeServiceAccount, domain.AccessBindingStatusActive, true, true},
		{"service_account/revoked", domain.SubjectTypeServiceAccount, domain.AccessBindingStatusRevoked, true, true},
		{"service_account/revoked_fact_removed", domain.SubjectTypeServiceAccount, domain.AccessBindingStatusRevoked, true, false},
		{"group/active", domain.SubjectTypeGroup, domain.AccessBindingStatusActive, false, true},
		{"group/active_fact_removed", domain.SubjectTypeGroup, domain.AccessBindingStatusActive, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := prepareSAStateFixtureWithCarrier(t, false, false, true, tc.recipient)
			intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityBinding, Bundle: w.r.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
			applyHistory := func(query string, args ...any) {
				t.Helper()
				tx, err := w.r.admin.Begin(w.r.ctx)
				require.NoError(t, err)
				require.NoError(t, policyFixtureApply(w.r.ctx, tx, intent, query, args...))
			}

			var recipientID string
			require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT subject_id FROM ONLY kaname.access_bindings WHERE id=$1`, w.selfBinding).Scan(&recipientID))
			subject := domain.FGASubjectRef(string(tc.recipient), recipientID)
			// Model records inherited at FULL cutover. The current update-only
			// rule and its checked projection can produce editor. The strongest
			// fact from the former wildcard rule may still be on disk.
			applyHistory(`WITH ledger AS (
 INSERT INTO kaname.access_binding_emitted_tuples(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
 VALUES($1,'iam.serviceAccount',$2,$3,'admin','iam_service_account:'||$2,'member') RETURNING fga_user,relation
) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'iam_service_account',$2,relation,fga_user FROM ledger`, w.selfBinding, w.sa.ID, subject)
			assertMaterialization := func(wantFact bool) {
				t.Helper()
				var ledger, fact bool
				require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_type='iam.serviceAccount'
     AND member_object_id=$2 AND fga_user=$3 AND relation='admin' AND object='iam_service_account:'||$2 AND source='member'),
 EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=$2
     AND subject=$3 AND relation='admin' AND condition_name='' AND condition_params='{}'::jsonb)`,
					w.selfBinding, w.sa.ID, subject).Scan(&ledger, &fact))
				require.True(t, ledger)
				require.Equal(t, wantFact, fact)
			}
			assertMaterialization(true)

			if tc.expired {
				applyHistory(`UPDATE ONLY kaname.access_bindings SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, w.selfBinding)
			}
			if tc.status == domain.AccessBindingStatusRevoked {
				applyHistory(`UPDATE ONLY kaname.access_bindings
 SET status='REVOKED',revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, w.selfBinding, w.clusterAdmin)
			}
			if tc.expired {
				// Isolate the unmatched admin fact from the ordinary facts of
				// an inactive source. The ledger keeps its complete history.
				applyHistory(`DELETE FROM ONLY kaname.relation_fact f USING ONLY kaname.access_binding_emitted_tuples l
 WHERE l.binding_id=$1 AND f.object_type='iam_service_account' AND f.object_id=$2 AND f.subject=$3
 AND l.object='iam_service_account:'||$2 AND l.fga_user=f.subject AND l.relation=f.relation AND f.relation<>'admin'`,
					w.selfBinding, w.sa.ID, subject)
			}
			if !tc.retained {
				applyHistory(`DELETE FROM ONLY kaname.relation_fact
 WHERE object_type='iam_service_account' AND object_id=$1 AND relation='admin' AND subject=$2`, w.sa.ID, subject)
			}

			w.activate(t)
			issuer := declarerCtx(w.r.ctx, w.clusterAdmin)
			disable, err := w.execute(issuer, false)
			require.NoError(t, err)
			require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, disable.ID).Error)
			require.False(t, saStateEnabled(t, w))
			var status domain.AccessBindingStatus
			var expired, updateOnly bool
			require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT b.status,coalesce(b.expires_at<clock_timestamp(),false),
 r.rules='[{"module":"iam","resources":["serviceAccount"],"verbs":["update"]}]'::jsonb
 FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles r ON r.id=b.role_id WHERE b.id=$1`,
				w.selfBinding).Scan(&status, &expired, &updateOnly))
			require.Equal(t, tc.status, status)
			require.Equal(t, tc.expired, expired)
			require.True(t, updateOnly, "the source's current rule cannot produce an admin fact")
			assertMaterialization(tc.retained)

			if tc.retained {
				before := saStateSnapshot(t, w)
				actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.clusterAdmin)}
				writer, err := w.factory.ServiceAccountStateWriter(issuer, w.sa.ID, true, actor)
				defer policyFixtureRollback(writer)
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				require.Nil(t, writer)
				require.Equal(t, before, saStateSnapshot(t, w))
				assertMaterialization(true)
				return
			}

			// The ledger survives cleanup. An active group carrier still
			// legitimately restores its current, projected rights.
			enable, err := w.execute(issuer, true)
			require.NoError(t, err)
			require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, enable.ID).Error)
			require.True(t, saStateEnabled(t, w))
			assertMaterialization(false)
		})
	}
}
