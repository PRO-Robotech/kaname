// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

// previous-image.sh adds this test to the pinned v3 checkout. Both paths use
// that checkout's queue and staged reconciler with the same SQL as C08.
func TestBindingProjectV3KindAck(t *testing.T) {
	fixtures := os.Getenv("KANAME_C08_PROJECT_FIXTURES")
	require.True(t, filepath.IsAbs(fixtures))
	requestSQL, err := os.ReadFile(filepath.Join(fixtures, "pg-project-request.sql"))
	require.NoError(t, err)
	ackSQL, err := os.ReadFile(filepath.Join(fixtures, "pg-project-ack.sql"))
	require.NoError(t, err)

	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	base := context.WithoutCancel(world.r.ctx)
	r := bindingFunctionalRequestRig(t, world.r, base)
	var postgres, migrations int
	var latest int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int / 10000,
		count(*), max(version_id) FROM public.goose_db_version
		WHERE is_applied AND version_id>0`).Scan(&postgres, &migrations, &latest))
	require.Equal(t, 16, postgres)
	require.Equal(t, 212, migrations)
	require.EqualValues(t, 20261228044338, latest)

	const email = "aa-0123456789ab-queue@kaname.example.test"
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: personalBootstrapRegistrationStore(t, r, seat)})
	registered, err := registrar.Execute(r.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
	require.NoError(t, err)
	require.False(t, registered.Invited)
	var binding domain.AccessBindingID
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT b.id FROM ONLY kaname.access_bindings b
		JOIN ONLY kaname.projects p ON p.id=b.resource_id
		JOIN ONLY kaname.accounts a ON a.id=p.account_id
		WHERE b.resource_type='project' AND b.subject_type='user' AND b.subject_id=$1
		  AND a.owner_user_id=b.subject_id AND p.name='default' AND b.role_id=$2 AND b.status='ACTIVE'`,
		registered.View.User.ID, domain.ClusterAdminRoleID).Scan(&binding))
	require.NotEmpty(t, binding)

	checkAck := func(t *testing.T, r protocolRig, ticket json.RawMessage, generation, evidence string) {
		t.Helper()
		var got json.RawMessage
		require.NoError(t, r.runtime.QueryRow(r.ctx, string(ackSQL), ticket).Scan(&got))
		require.JSONEq(t, fmt.Sprintf(`[{"ordinal":1,"generation":%q,%s}]`, generation, evidence), string(got))
	}
	const pending = `"worker":null,"verifier":null,"source":"unresolved","status":"pending"`
	var selectorGeneration int64
	require.True(t, t.Run("selector", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		const worker = "c08-v3-selector"
		queue := kanamepg.NewBindingWorkQueue(r.runtime, worker)
		var ticket json.RawMessage
		require.NoError(t, r.admin.QueryRow(r.ctx, string(requestSQL), []string{email}).Scan(&ticket))
		var submitted map[domain.AccessBindingID]struct {
			Ordinal    int
			Generation string
			PassID     *string `json:"pass_id"`
		}
		require.NoError(t, json.Unmarshal(ticket, &submitted))
		require.Len(t, submitted, 1)
		request, found := submitted[binding]
		require.True(t, found)
		require.Equal(t, 1, request.Ordinal)
		require.Nil(t, request.PassID)
		checkAck(t, r, ticket, request.Generation, pending)

		claim, err := claimDeltaTarget(t, r, queue, binding, time.Minute)
		require.NoError(t, err)
		require.Equal(t, binding, claim.ID)
		require.Empty(t, claim.Pass)
		selectorGeneration = claim.Generation
		require.Positive(t, selectorGeneration)
		require.Equal(t, strconv.FormatInt(selectorGeneration, 10), request.Generation)
		claim.Observation = &seed.BindingObservation{}
		require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, claim), binding))
		checkAck(t, r, ticket, request.Generation, pending)
		verificationFinishClaim(t, r, queue, claim)
		checkAck(t, r, ticket, request.Generation,
			`"worker":"c08-v3-selector","verifier":"v3","source":"selector","status":"converged"`)
	}))

	t.Run("p8", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		const worker = "c08-v3-p8"
		queue := kanamepg.NewBindingWorkQueue(r.runtime, worker)
		var expected int
		var fingerprint string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),
			encode(sha256(convert_to(json_agg(id ORDER BY id)::text,'UTF8')),'hex')
			FROM kaname.access_bindings WHERE status='ACTIVE'`).Scan(&expected, &fingerprint))
		pass, err := queue.StartBindingPass(r.ctx, "startup", time.Hour)
		require.NoError(t, err)
		require.NotEmpty(t, pass.ID)
		require.Positive(t, expected)
		require.Equal(t, expected, pass.Size)
		var ticket json.RawMessage
		var planned int64
		// The planner alone submits this generation. No selector request is
		// added for the binding during the full pass.
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT generation,
			jsonb_build_object(binding_id,jsonb_build_object('ordinal',1,'generation',generation::text,'pass_id',pass_id))
			FROM kaname.binding_reconcile_census WHERE pass_id=$1::uuid AND binding_id=$2`,
			pass.ID, binding).Scan(&planned, &ticket))
		require.Greater(t, planned, selectorGeneration)
		generation := strconv.FormatInt(planned, 10)
		checkAck(t, r, ticket, generation, pending)

		engine := bindingStageEngine(t, r, nil)
		for range pass.Size {
			claim, err := queue.ClaimBinding(r.ctx, time.Minute)
			require.NoError(t, err)
			require.NotEmpty(t, claim.ID)
			require.Equal(t, pass.ID, claim.Pass)
			if claim.ID == binding {
				require.Equal(t, planned, claim.Generation)
			}
			claim.Observation = &seed.BindingObservation{}
			require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
			if claim.ID == binding {
				checkAck(t, r, ticket, generation, pending)
			}
			verificationFinishClaim(t, r, queue, claim)
		}
		report, done, err := queue.ReadBindingPass(r.ctx, pass)
		require.NoError(t, err)
		require.True(t, done)
		require.True(t, report.Executed)
		require.Equal(t, expected, report.BindingsExamined)
		require.Equal(t, expected, report.BindingsReconciled)
		require.Zero(t, report.BindingsDeferred)
		require.Zero(t, report.BindingsFailed)
		require.Equal(t, fingerprint, report.BindingFingerprint)
		checkAck(t, r, ticket, generation,
			`"worker":"c08-v3-p8","verifier":"v3","source":"p8","status":"converged"`)
	})
}
