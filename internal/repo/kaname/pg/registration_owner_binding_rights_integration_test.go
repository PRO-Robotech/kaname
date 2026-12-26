// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestRegistrationOwnerBindingRightsBeforeWorker(t *testing.T) {
	for _, profile := range []string{"gen1-enrolled", "full"} {
		t.Run(profile, func(t *testing.T) {
			r, store := registrationBindingWorkRig(t, profile)
			peer := registrationBindingWorkPeer(t, r, profile)
			registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
			out, err := registrar.Execute(r.ctx, registration.Input{
				Email: "review-owner-check-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
			})
			require.NoError(t, err)
			binding := ownerBindingFor(t, r.ctx, peer.runtime, out.View.User.AccountID)
			project := requireRegistrationCommitted(t, peer, out, binding)
			plans, err := authzmodel.New(r.bundle.ModelSource())
			require.NoError(t, err)
			checker := kanamepg.NewPrimaryAccountDecisions(peer.runtime, plans)
			user := "user:" + string(out.View.User.ID)
			check := func(object string, want bool) {
				t.Helper()
				got, err := checker.Check(r.ctx, user, "v_get", object)
				require.NoError(t, err)
				require.Equal(t, want, got, object)
			}
			check("project:"+project, false)
			check("account:"+string(out.View.User.AccountID), false)

			verification, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
				RequirePreparedWrite: true, Store: admissionVerificationStore{kanamepg.NewHumanSessionRepo(r.runtime), store}, Pace: admissionPace(),
			})
			require.NoError(t, err)
			outcome, err := verification.Execute(r.ctx, humansession.ConfirmVerificationInput{
				Bearer: out.Bearer, Code: admissionLetter(t, r, out.View.User.ID, "mail.verification.send"),
			})
			require.NoError(t, err)
			require.True(t, outcome.View.EmailVerified)
			require.False(t, ledgerHasTuple(t, r.ctx, peer.runtime, binding, user, "v_get", "project:"+project))
			var completed int64
			require.NoError(t, peer.runtime.QueryRow(r.ctx, `SELECT completed FROM kaname.binding_reconcile_work WHERE binding_id=$1`, binding).Scan(&completed))
			require.Zero(t, completed)
			check("project:"+project, true)
			check("account:"+string(out.View.User.AccountID), true)
			check("account:"+r.b, false)
		})
	}
}
