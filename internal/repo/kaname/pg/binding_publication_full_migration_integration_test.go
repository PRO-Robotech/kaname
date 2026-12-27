// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	bindingPublicationProducer = "kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)"
	bindingPublicationGen1Body = "ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d"
	bindingPublicationBothBody = "51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5"
	legacyProjectSweepAttempts = 4
)

func checkBindingPublicationProducer(t *testing.T, r protocolRig, digest string) uint32 {
	t.Helper()
	var oid uint32
	var actual string
	var private bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.oid,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
		p.proowner=current_user::regrole AND NOT p.prosecdef AND p.provolatile='v'
		AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		AND NOT has_function_privilege($2::name,p.oid,'EXECUTE')
		AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
		                WHERE a.grantee<>p.proowner)
		FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, bindingPublicationProducer, r.role).
		Scan(&oid, &actual, &private))
	require.Equal(t, digest, actual)
	require.True(t, private)
	return oid
}

func bindingPublicationHistory(t *testing.T, r protocolRig, binding domain.AccessBindingID) []string {
	t.Helper()
	// Row versions make rewrites of otherwise equal, previously committed records visible.
	var rows []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT coalesce(array_agg(
		jsonb_build_array(d.xmin::text,to_jsonb(d))::text ORDER BY d.scope,d.revision),ARRAY[]::text[])
		FROM ONLY kaname_reconcile.binding_publication_delta d WHERE d.binding_id=$1`, binding).Scan(&rows))
	return rows
}

func TestBindingPublicationFullMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_binding_publication_full.sql")
	require.EqualValues(t, 20261227065630, stage.version)
	require.EqualValues(t, 20261227065600, previous)
	ancestor := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, ancestor)
	var serverVersion int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)
	target := seedBindingPublicationTarget(t, r, r.a, "full_migration_target", "project")
	gen1 := seedBindingPublicationTarget(t, r, r.b, "full_migration_gen1", "project")
	full := seedBindingPublicationTarget(t, r, r.b, "full_migration_full", "project")
	legacy := seedBindingPublicationTarget(t, r, r.b, "full_migration_legacy", "project")
	reup := seedBindingPublicationTarget(t, r, r.b, "full_migration_reup", "project")
	var creators [legacyProjectSweepAttempts]string
	for i := range creators {
		creators[i], _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("legacy-c%d", i))
	}
	provider := historicalMigrationProvider(t, r, ancestor)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, gen1.binding))
	gen1History := bindingPublicationHistory(t, r, gen1.binding)
	require.NotEmpty(t, gen1History)
	oid := checkBindingPublicationProducer(t, r, bindingPublicationGen1Body)

	// Opening the private producer would invalidate the proof on upgrade.
	runtimeRole := pgx.Identifier{r.role}.Sanitize()
	_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+bindingPublicationProducer+" TO "+runtimeRole)
	require.NoError(t, err)
	_, err = provider.UpByOne(r.ctx)
	bindingVerificationSQLState(t, err, "55000")
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+bindingPublicationProducer+" FROM "+runtimeRole)
	require.NoError(t, err)
	applied, err := provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, applied.Source.Version)
	require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationBothBody))
	require.Equal(t, gen1History, bindingPublicationHistory(t, r, gen1.binding))

	// Use the same database and journal across the owner-controlled writer change.
	oldRepo := r.repo
	require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
	r.repo, _ = fullContractActivate(t, r)
	require.Error(t, oldRepo.ValidateStagedWriterContract(r.ctx))
	require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(r.ctx, full.binding))
	fullHistory := bindingPublicationHistory(t, r, full.binding)
	require.NotEmpty(t, fullHistory)
	require.Equal(t, gen1History, bindingPublicationHistory(t, r, gen1.binding))

	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	sweep := startProjectPublicationSweep(t, r, claim, bindingAccountDeltaFullEngine)
	gate := sweep.pause(t)
	require.Contains(t, gate.sql, "SELECT kaname.authority_protocol_enter_typed_v3(")

	// Downgrade must reject metadata drift and retain an in-flight claim and
	// the row versions of older witnesses when run against the expected source.
	_, err = r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingPublicationProducer+" STABLE")
	require.NoError(t, err)
	_, err = provider.Down(r.ctx)
	bindingVerificationSQLState(t, err, "55000")
	_, err = r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingPublicationProducer+" VOLATILE")
	require.NoError(t, err)
	image := bindingVerificationPreserved(t, r, claim)
	rolledBack, err := provider.Down(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, rolledBack.Source.Version)
	require.Equal(t, image, bindingVerificationPreserved(t, r, claim))
	require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationGen1Body))
	require.Equal(t, gen1History, bindingPublicationHistory(t, r, gen1.binding))
	require.Equal(t, fullHistory, bindingPublicationHistory(t, r, full.binding))

	before := readProjectPublicationEpoch(t, r, r.b)
	require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(r.ctx, legacy.binding))
	after := readProjectPublicationEpoch(t, r, r.b)
	require.Greater(t, after.account, before.account)
	require.Empty(t, bindingPublicationHistory(t, r, legacy.binding))
	verificationAssertUnapplied(t, r, claim)
	close(gate.resume)
	sweep.finish(t, 2, 1, verificationRebase)
	verificationFinishClaim(t, r, queue, claim)
	checkVerificationAccess(t, r, target.user, "v_get", "project:"+string(target.project), "project:"+string(legacy.project))

	base := context.WithoutCancel(r.ctx)
	t.Run("C01_account_create_conflicts", func(t *testing.T) {
		checkLegacyProjectAccountCreateConflicts(t, bindingFunctionalRequestRig(t, r, base), target, creators)
	})
	r = bindingFunctionalRequestRig(t, r, base)
	applied, err = provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, applied.Source.Version)
	require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationBothBody))
	require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(r.ctx, reup.binding))
	reappliedHistory := bindingPublicationHistory(t, r, reup.binding)
	require.NotEmpty(t, reappliedHistory)
	require.Equal(t, gen1History, bindingPublicationHistory(t, r, gen1.binding))
	require.Equal(t, fullHistory, bindingPublicationHistory(t, r, full.binding))
	t.Logf("server_version_num=%d Gen1=%d FULL=%d after_down=0 after_reapply=%d", serverVersion, len(gen1History), len(fullHistory), len(reappliedHistory))
}

func checkLegacyProjectAccountCreateConflicts(t *testing.T, r protocolRig, target bindingPublicationTarget, creators [legacyProjectSweepAttempts]string) {
	factory, err := kanamepg.NewCRUDWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	w := sevenCRUDPublicWorld{ctx: r.ctx, ops: operations.NewRepo(r.runtime, "kaname")}
	create := accountapp.NewCreateAccountUseCase(r.repo, w.ops).RequireAccountCreationAuthority().WithAccountCreateWriter(factory)
	handler := accountapp.NewHandler(create, nil, nil, nil, nil)

	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startProjectAccountCreateSweep(t, r, claim, legacyProjectSweepAttempts, true)
	projectIDs := make([]string, 0, len(creators))
	for i, creator := range creators {
		gate := sweep.pause(t)
		require.Contains(t, gate.sql, "SELECT kaname.authority_protocol_enter_typed_v3(")
		require.Equal(t, "global", gate.args[0])
		require.Equal(t, i+1, sweep.censuses)

		before := readProjectAccountCreateEpochs(t, r)
		op, err := handler.Create(declarerCtx(r.ctx, creator), &iamv1.CreateAccountRequest{
			Name: fmt.Sprintf("legacy-independent-account-%d", i),
		})
		require.NoError(t, err)
		require.NotNil(t, op)
		done := sevenCRUDOwnOperation(t, w, op.GetId())
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
		meta := accountCreateGrantMetadata(t, done)
		require.NotEmpty(t, meta.GetAccountId())
		require.NotEmpty(t, meta.GetDefaultProjectId())
		after := readProjectAccountCreateEpochs(t, r)
		checkProjectAccountCreateCommit(t, r, creator, meta, i+1, before, after)
		projectIDs = append(projectIDs, meta.GetDefaultProjectId())
		verificationAssertUnapplied(t, r, claim)
		close(gate.resume)
	}
	select {
	case <-sweep.done:
	case <-sweep.ctx.Done():
		t.Fatal(sweep.ctx.Err())
	}
	require.ErrorIs(t, sweep.err, iamerr.ErrAborted)
	require.ErrorIs(t, sweep.err, kaname.ErrBindingStageEpochChanged)
	require.ErrorContains(t, sweep.err, "binding stage retry exhausted")
	pgErr := bindingVerificationSQLState(t, sweep.err, "40001")
	require.Equal(t, "binding stage changed", pgErr.Message)
	require.Equal(t, legacyProjectSweepAttempts, sweep.censuses)
	require.Zero(t, sweep.applies)
	require.Len(t, sweep.conflicts, legacyProjectSweepAttempts)
	for _, conflict := range sweep.conflicts {
		require.Contains(t, conflict, verificationRebase)
	}
	verificationAssertUnapplied(t, r, claim)
	var members int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.access_binding_target_members
		WHERE binding_id=$1 AND object_type='iam.project' AND object_id=ANY($2::text[])`,
		target.binding, projectIDs).Scan(&members))
	_, audits := projectAccountCreateRejections(t, r, target.binding, projectIDs)
	require.Zero(t, members)
	require.Zero(t, audits)
	own := "project:" + string(target.project)
	for _, projectID := range projectIDs {
		foreign := "project:" + projectID
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", foreign))
		checkVerificationAccess(t, r, target.user, "v_get", own, foreign)
	}

	outcome, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeFailed, outcome)
	var failedObservation int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*)
		FROM kaname.binding_reconcile_observation WHERE binding_id=$1 AND generation=$2
		  AND outcome='failed' AND NOT recovered AND jsonb_array_length(attempts)=$3
		  AND NOT EXISTS (SELECT FROM jsonb_array_elements(attempts) a
		                  WHERE a->>'conflict' IS DISTINCT FROM 'snapshot' OR a ? 'apply_ns')`,
		claim.ID, claim.Generation, legacyProjectSweepAttempts).Scan(&failedObservation))
	require.Equal(t, 1, failedObservation)

	peer := kanamepg.NewBindingWorkQueue(r.runtime, "binding-publication-legacy-recovery")
	retryCtx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var due bool
		require.NoError(c, r.runtime.QueryRow(retryCtx, `SELECT requested=$2 AND completed<$2
			AND failures=1 AND lease_token IS NULL AND available_at<=clock_timestamp()
			FROM kaname.binding_reconcile_work WHERE binding_id=$1`, claim.ID, claim.Generation).Scan(&due))
		require.True(c, due, "the failed generation must become eligible again")
	}, 5*time.Second, 20*time.Millisecond)
	recovery, err := claimDeltaTarget(t, r, peer, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, recovery.ID)
	require.Equal(t, claim.Generation, recovery.Generation)
	require.NotEqual(t, claim.Token, recovery.Token)
	require.Empty(t, recovery.Applied)
	fresh := startProjectPublicationSweep(t, r, recovery, bindingAccountDeltaFullEngine)
	gate := fresh.pause(t)
	require.Equal(t, "global", gate.args[0])
	close(gate.resume)
	fresh.finish(t, 1, 1, "")
	verificationFinishClaim(t, r, peer, recovery)
	for _, projectID := range projectIDs {
		members, audits := projectAccountCreateRejections(t, r, target.binding, []string{projectID})
		require.Equal(t, 1, members)
		require.Equal(t, 1, audits)
		checkVerificationAccess(t, r, target.user, "v_get", own, "project:"+projectID)
	}
	t.Logf("account_creates=%d snapshot_conflicts=%d SQLSTATE=%s stale_applies=%d failed_ack=%s fresh_ack=converged",
		len(projectIDs), len(sweep.conflicts), pgErr.Code, sweep.applies, outcome)
}
