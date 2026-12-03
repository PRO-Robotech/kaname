// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestPersonalBootstrapDecisionBoundToTransaction(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			w, _, seat := personalBootstrapTestRig(t, phase, false, nil)
			r := w.r
			var canIssue, canRead bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(
				'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)','EXECUTE'),
				has_column_privilege('kaname.authority_personal_bootstrap_ticket','secret_bytes','SELECT')`).Scan(&canIssue, &canRead))
			require.False(t, canIssue)
			require.False(t, canRead)
			var ticket string
			var key []byte
			require.NoError(t, seat.QueryRow(r.ctx, `SELECT ticket_id::text,secret
				FROM kaname.authority_personal_bootstrap_ticket_issue_v1('fresh',NULL)`).Scan(&ticket, &key))
			defer clear(key)

			account := ids.NewID(domain.PrefixAccount)
			second := ids.NewID(domain.PrefixAccount)
			in := kaname.PersonalBootstrapIntent{
				Fresh: true, Actor: "system", UserID: domain.UserID(ids.NewID(domain.PrefixUser)),
				Email: "fresh@example.invalid", ExternalID: domain.NewOwnLaneSubject(),
				AccountID: domain.AccountID(account), ProjectID: domain.ProjectID(ids.NewID(domain.PrefixProject)),
				OwnerBindingID:   domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
				ProjectBindingID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
				Names:            [2]domain.AccountName{domain.AccountName("personal-cloud-" + account[len(account)-6:]), domain.AccountName("personal-cloud-" + second[len(second)-6:])},
			}
			body, err := json.Marshal(in)
			require.NoError(t, err)
			start := func() (pgx.Tx, []byte) {
				tx, err := r.runtime.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, tx)
				r.enter(t, tx, kaname.AuthorityWriteIntent{Kind: kaname.AuthorityIdentity, Bundle: r.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}, "participant")
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_personal_bootstrap_prepare_v1($1::uuid,'fresh',$2::jsonb,'')`, ticket, body)
				require.NoError(t, err)
				var digest []byte
				require.NoError(t, tx.QueryRow(r.ctx, `SELECT digest FROM kaname.authority_personal_bootstrap_clock_v1($1::uuid)`, ticket).Scan(&digest))
				require.Len(t, digest, sha256.Size)
				return tx, digest
			}
			before := personalBootstrapSnapshot(t, w)
			first, digest := start()
			mac := hmac.New(sha256.New, key)
			_, err = mac.Write(digest)
			require.NoError(t, err)
			prior := mac.Sum(nil)
			defer clear(prior)
			require.NoError(t, first.Rollback(r.ctx))

			next, nextDigest := start()
			require.NotEqual(t, digest, nextDigest)
			_, err = next.Exec(r.ctx, `SELECT kaname.authority_personal_bootstrap_accept_v1($1::uuid,$2)`, ticket, prior)
			var denied *pgconn.PgError
			require.ErrorAs(t, err, &denied)
			require.Equal(t, "42501", denied.Code)
			require.NoError(t, next.Rollback(r.ctx))
			require.Equal(t, before, personalBootstrapSnapshot(t, w))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.authority_personal_bootstrap_ticket
				WHERE id=$1::uuid AND held_transaction IS NULL AND held_backend IS NULL`, ticket))
		})
	}
}
