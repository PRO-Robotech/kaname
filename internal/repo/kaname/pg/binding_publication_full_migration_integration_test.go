// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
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

type bindingPublicationProducerImage struct {
	definition, attributes string
}

func readBindingPublicationProducer(t *testing.T, r protocolRig) bindingPublicationProducerImage {
	t.Helper()
	var image bindingPublicationProducerImage
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_functiondef(p.oid),(to_jsonb(p)-'prosrc')::text
		FROM pg_proc p WHERE p.oid=$1::regprocedure`, bindingPublicationProducer).
		Scan(&image.definition, &image.attributes))
	return image
}

func checkBindingPublicationBodyDrift(t *testing.T, r protocolRig, provider *goose.Provider, version int64,
	claim seed.BindingClaim, up bool,
) {
	t.Helper()
	expected := readBindingPublicationProducer(t, r)
	original := userUnblockUpgradeBody(t, r, bindingPublicationProducer)
	// A PL/pgSQL comment changes the exact body without changing its behavior.
	userUnblockUpgradeSetBody(t, r, bindingPublicationProducer, original+"\n-- binding publication migration test\n")
	drifted := readBindingPublicationProducer(t, r)
	require.NotEqual(t, expected.definition, drifted.definition)
	require.Equal(t, expected.attributes, drifted.attributes, "only the body changed")
	ledger := userUnblockUpgradeLedger(t, r, provider, version)
	preserved := bindingVerificationPreserved(t, r, claim)
	verificationAssertUnapplied(t, r, claim)

	var err error
	if up {
		_, err = provider.UpByOne(r.ctx)
	} else {
		_, err = provider.Down(r.ctx)
	}
	bindingVerificationSQLState(t, err, "55000")
	require.Equal(t, drifted, readBindingPublicationProducer(t, r))
	require.Equal(t, ledger, userUnblockUpgradeLedger(t, r, provider, version))
	require.Equal(t, preserved, bindingVerificationPreserved(t, r, claim))
	verificationAssertUnapplied(t, r, claim)

	userUnblockUpgradeSetBody(t, r, bindingPublicationProducer, original)
	require.Equal(t, expected, readBindingPublicationProducer(t, r))
}

func installHistoricalPublicationAttestation(t *testing.T, r protocolRig) {
	t.Helper()
	// The existing publication trace reads only the attestation fields used
	// by the check, on the signed connection in this disposable database.
	_, err := r.admin.Exec(r.ctx, `
		CREATE FUNCTION public.test_project_publication_attestation()
		RETURNS TABLE(contract integer,mode text,kind text,purpose text,profile text,xid text)
		LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
		    SELECT (p->>'writer_contract')::integer,p->>'mode',p->>'kind',p->>'purpose',
		        p->>'consumer_profile',p->>'transaction_id'
		    FROM kaname.authority_protocol_attestation() p
		$$;
		REVOKE ALL ON FUNCTION public.test_project_publication_attestation() FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION public.test_project_publication_attestation() TO `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
}

func historicalPublicationWriter(contract int) (
	func(*testing.T, protocolRig, pgx.QueryTracer) *reconcile.Reconciler, string,
) {
	if contract == 2 {
		return bindingAccountDeltaFullEngine, "SELECT kaname.authority_protocol_enter_typed_v3"
	}
	return bindingStageEngine, "SELECT kaname.authority_protocol_enter_typed_v2"
}

func checkHistoricalPublicationCommit(t *testing.T, r protocolRig, publisher, foreign bindingPublicationTarget,
	contract int, witnessed bool,
) {
	t.Helper()
	build, entry := historicalPublicationWriter(contract)
	user, own, other := "user:"+publisher.user, "project:"+string(publisher.project), "project:"+string(foreign.project)
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, publisher.binding, user, "v_get", own))
	before := readProjectPublicationEpoch(t, r, r.b)
	trace := &projectPublicationTrace{}
	require.NoError(t, build(t, r, trace).SweepBinding(r.ctx, publisher.binding))
	require.NoError(t, trace.inspectErr)
	require.Equal(t, 1, trace.finalized)
	proof := trace.attestation
	require.Equal(t, projectPublicationAttestation{
		entry: entry, mode: "global", kind: "binding", purpose: "participant", profile: "typed", xid: proof.xid, contract: contract,
	}, proof)
	require.NotEmpty(t, proof.xid)
	after := readProjectPublicationEpoch(t, r, r.b)
	bumps := after.account - before.account
	require.Positive(t, bumps)
	require.Equal(t, bumps, after.sum-before.sum)
	require.Equal(t, before.root, after.root)
	require.Equal(t, before.generation, after.generation)
	require.Equal(t, before.count, after.count)

	var active, rejected, tuples, rows, complete int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `
		WITH publisher_xmin AS (SELECT mod($6::text::numeric,4294967296)::text::xid AS xid)
		SELECT
		    (SELECT count(*) FROM ONLY kaname.access_binding_target_members m,publisher_xmin x
		     WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='ACTIVE' AND m.xmin=x.xid),
		    (SELECT count(*) FROM ONLY kaname.access_binding_target_members m,publisher_xmin x
		     WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$3 AND verification_status='REJECTED' AND m.xmin=x.xid),
		    (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples t,publisher_xmin x
		     WHERE binding_id=$1 AND object='project:'||$2 AND fga_user=$4 AND relation='v_get' AND t.xmin=x.xid),
		    count(d.*),
		    count(d.*) FILTER (WHERE d.scope=$5 AND d.binding_id=$1 AND d.event_xid=$6::text::xid8 AND d.xmin=x.xid
		        AND d.slot=mod(d.revision,4096) AND d.generation=$7 AND d.revision>$8 AND d.revision<=$9
		        AND cardinality(d.group_ids)=0 AND cardinality(d.effective_group_ids)=0)
		FROM publisher_xmin x LEFT JOIN ONLY kaname_reconcile.binding_publication_delta d
		  ON d.binding_id=$1 OR d.event_xid=$6::text::xid8 OR (d.scope=$5 AND d.revision>$8 AND d.revision<=$9)`,
		publisher.binding, publisher.project, foreign.project, user, r.b, proof.xid, after.generation, before.account, after.account).
		Scan(&active, &rejected, &tuples, &rows, &complete))
	require.EqualValues(t, 2, active)
	require.EqualValues(t, 1, rejected)
	require.EqualValues(t, 1, tuples)
	if witnessed {
		require.Equal(t, bumps, rows)
		require.Equal(t, rows, complete)
	} else {
		require.Zero(t, rows)
	}
	checkVerificationAccess(t, r, publisher.user, "v_get", own, other)
	t.Logf("contract=%d binding=%s scope=%s generation=%s xid=%s revisions=(%d,%d] sum_increase=%d witness_rows=%d complete=%d",
		contract, publisher.binding, r.b, after.generation, proof.xid, before.account, after.account, after.sum-before.sum, rows, complete)
}

type historicalPublicationConsumer struct {
	target   bindingPublicationTarget
	queue    *kanamepg.BindingWorkQueue
	claim    seed.BindingClaim
	sweep    *verificationSweep
	gate     verificationStatement
	original []byte
}

func pauseHistoricalPublicationConsumer(t *testing.T, r protocolRig, target bindingPublicationTarget, contract int) historicalPublicationConsumer {
	t.Helper()
	build, entry := historicalPublicationWriter(contract)
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startProjectPublicationSweep(t, r, claim, build)
	gate := sweep.pause(t)
	require.True(t, strings.HasPrefix(gate.sql, entry+"("))
	require.Equal(t, "global", gate.args[0])
	require.Equal(t, 1, sweep.censuses)
	var original []byte
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_binding_epoch_read(NULL::text[])`).Scan(&original))
	return historicalPublicationConsumer{target: target, queue: queue, claim: claim, sweep: sweep, gate: gate, original: original}
}

func (c historicalPublicationConsumer) finish(t *testing.T, r protocolRig, publisher bindingPublicationTarget, witnessed bool) {
	t.Helper()
	verificationAssertUnapplied(t, r, c.claim)
	close(c.gate.resume)
	attempts, conflict := 1, ""
	if !witnessed {
		attempts, conflict = 2, verificationRebase
	}
	c.sweep.finish(t, attempts, 1, conflict)
	require.Equal(t, attempts, c.sweep.rebases)
	require.Len(t, c.sweep.rebaseVectors, attempts)
	require.JSONEq(t, string(c.original), string(c.sweep.rebaseVectors[0]))
	if !witnessed {
		require.NotEqual(t, string(c.original), string(c.sweep.rebaseVectors[1]), "retry used a fresh snapshot")
	}
	require.Len(t, c.claim.Observation.Attempts, attempts)
	require.Equal(t, "v2", c.claim.Observation.Attempts[attempts-1].ProjectVerifier)
	own, foreign := "project:"+string(c.target.project), "project:"+string(publisher.project)
	user := "user:" + c.target.user
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, c.claim.ID, user, "v_get", own))
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, c.claim.ID, user, "v_get", foreign))
	checkVerificationAccess(t, r, c.target.user, "v_get", own, foreign)
	var rejected int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.access_binding_target_members
		WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='REJECTED'`,
		c.claim.ID, publisher.project).Scan(&rejected))
	require.Equal(t, 1, rejected)
	verificationFinishClaim(t, r, c.queue, c.claim)
	var verifier string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT o.attempts->-1->>'project_verifier'
		FROM kaname.binding_reconcile_observation o
		JOIN kaname.binding_reconcile_completion c USING (binding_id,generation,worker,claimed_at)
		WHERE o.binding_id=$1 AND o.generation=$2 AND o.xmin=c.xmin
		  AND o.outcome=c.outcome AND c.outcome='converged' AND NOT o.recovered
		  AND jsonb_array_length(o.attempts)=$3 AND o.attempts->-1->>'path'='global'
		  AND o.attempts->-1->'apply_phases' ? 'commit_ns'`,
		c.claim.ID, c.claim.Generation, attempts).Scan(&verifier))
	require.Equal(t, "v2", verifier)
	t.Logf("confirmed binding=%s generation=%d verifier=%s censuses=%d conflicts=%d applies=%d",
		c.claim.ID, c.claim.Generation, verifier, c.sweep.censuses, len(c.sweep.conflicts), c.sweep.applies)
}

// Bind the transition to the executable which actually ran the checks.
// Both C06 paths report the observed Goose version, including on Down,
// where Source.Version identifies the migration that was removed.
func bindingC06History(t *testing.T, provider *goose.Provider, scope string) func(*testing.T, protocolRig, string, int64) {
	t.Helper()
	name, err := os.Executable()
	require.NoError(t, err)
	executable, err := os.Open(name)
	require.NoError(t, err)
	digest := sha256.New()
	size, readErr := io.Copy(digest, executable)
	require.NoError(t, executable.Close())
	require.NoError(t, readErr)
	require.Positive(t, size)
	hash := digest.Sum(nil)
	return func(t *testing.T, r protocolRig, phase string, target int64) {
		t.Helper()
		version, err := provider.GetDBVersion(r.ctx)
		require.NoError(t, err)
		require.Equal(t, target, version)
		t.Logf("C06 scope=%s phase=%s goose=%d binary_sha256=%x", scope, phase, version, hash)
	}
}

func TestBindingPublicationFullMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_binding_publication_full.sql")
	require.EqualValues(t, 20261228044314, stage.version)
	require.EqualValues(t, 20261228044311, previous)
	ancestor := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, ancestor)
	var serverVersion int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)
	base := context.WithoutCancel(r.ctx)
	target := seedBindingPublicationTarget(t, r, r.a, "full_migration_target", "project")
	gen1Target := seedBindingPublicationTarget(t, r, r.a, "gen1_target", "project")
	fullTarget := seedBindingPublicationTarget(t, r, r.a, "full_target", "project")
	earlier := seedBindingPublicationTarget(t, r, r.b, "prior_gen1", "project")
	gen1 := seedBindingPublicationTarget(t, r, r.b, "full_migration_gen1", "project")
	full := seedBindingPublicationTarget(t, r, r.b, "full_migration_full", "project")
	legacy := seedBindingPublicationTarget(t, r, r.b, "full_migration_legacy", "project")
	reup := seedBindingPublicationTarget(t, r, r.b, "full_migration_reup", "project")
	var creators [legacyProjectSweepAttempts]string
	for i := range creators {
		creators[i], _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("legacy-c%d", i))
	}
	provider := historicalMigrationProvider(t, r, ancestor)
	r = bindingFunctionalRequestRig(t, r, base)
	observe := bindingC06History(t, provider, "publication")
	observe(t, r, "initial", previous)
	installHistoricalPublicationAttestation(t, r)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	checkHistoricalPublicationCommit(t, r, earlier, target, 1, true)
	earlierHistory := bindingPublicationHistory(t, r, earlier.binding)
	oid := checkBindingPublicationProducer(t, r, bindingPublicationGen1Body)
	gen1Producer := readBindingPublicationProducer(t, r)

	// Opening the private producer would invalidate the proof on upgrade.
	runtimeRole := pgx.Identifier{r.role}.Sanitize()
	_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+bindingPublicationProducer+" TO "+runtimeRole)
	require.NoError(t, err)
	_, err = provider.UpByOne(r.ctx)
	bindingVerificationSQLState(t, err, "55000")
	userUnblockUpgradeLedger(t, r, provider, previous)
	_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+bindingPublicationProducer+" FROM "+runtimeRole)
	require.NoError(t, err)
	applied, err := provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, applied.Source.Version)
	observe(t, r, "up", stage.version)
	require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationBothBody))
	bothProducer := readBindingPublicationProducer(t, r)
	require.Equal(t, gen1Producer.attributes, bothProducer.attributes)
	require.Equal(t, earlierHistory, bindingPublicationHistory(t, r, earlier.binding))
	if !t.Run("C06_historical_gen1_v2", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		consumer := pauseHistoricalPublicationConsumer(t, r, gen1Target, 1)
		checkHistoricalPublicationCommit(t, r, gen1, gen1Target, 1, true)
		consumer.finish(t, r, gen1, true)
	}) {
		return
	}
	gen1History := bindingPublicationHistory(t, r, gen1.binding)

	// Use the same database and journal across the owner-controlled writer change.
	r = bindingFunctionalRequestRig(t, r, base)
	oldRepo := r.repo
	require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
	r.repo, _ = fullContractActivate(t, r)
	require.Error(t, oldRepo.ValidateStagedWriterContract(r.ctx))
	if !t.Run("C06_historical_full_v2", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		consumer := pauseHistoricalPublicationConsumer(t, r, fullTarget, 2)
		checkHistoricalPublicationCommit(t, r, full, fullTarget, 2, true)
		consumer.finish(t, r, full, true)
	}) {
		return
	}
	fullHistory := bindingPublicationHistory(t, r, full.binding)
	checkOlderPublications := func(t *testing.T, r protocolRig) {
		t.Helper()
		require.Equal(t, earlierHistory, bindingPublicationHistory(t, r, earlier.binding))
		require.Equal(t, gen1History, bindingPublicationHistory(t, r, gen1.binding))
		require.Equal(t, fullHistory, bindingPublicationHistory(t, r, full.binding))
	}
	checkOlderPublications(t, r)

	if !t.Run("C06_full_after_down_v2", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		consumer := pauseHistoricalPublicationConsumer(t, r, target, 2)
		// Keep the original attribute control alongside body-only drift.
		_, err := r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingPublicationProducer+" STABLE")
		require.NoError(t, err)
		_, err = provider.Down(r.ctx)
		bindingVerificationSQLState(t, err, "55000")
		_, err = r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingPublicationProducer+" VOLATILE")
		require.NoError(t, err)
		if !t.Run("body_only_rejects_down", func(t *testing.T) {
			checkBindingPublicationBodyDrift(t, r, provider, stage.version, consumer.claim, false)
		}) {
			return
		}

		image := bindingVerificationPreserved(t, r, consumer.claim)
		rolledBack, err := provider.Down(r.ctx)
		require.NoError(t, err)
		require.Equal(t, stage.version, rolledBack.Source.Version)
		userUnblockUpgradeLedger(t, r, provider, previous)
		observe(t, r, "down", previous)
		require.Equal(t, image, bindingVerificationPreserved(t, r, consumer.claim))
		require.Equal(t, gen1Producer, readBindingPublicationProducer(t, r))
		require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationGen1Body))
		checkOlderPublications(t, r)
		checkHistoricalPublicationCommit(t, r, legacy, target, 2, false)
		consumer.finish(t, r, legacy, false)
	}) {
		return
	}
	if !t.Run("C01_account_create_conflicts", func(t *testing.T) {
		checkLegacyProjectAccountCreateConflicts(t, bindingFunctionalRequestRig(t, r, base), target, creators)
	}) {
		return
	}
	t.Run("C06_full_after_reup_v2", func(t *testing.T) {
		r := bindingFunctionalRequestRig(t, r, base)
		consumer := pauseHistoricalPublicationConsumer(t, r, target, 2)
		if !t.Run("body_only_rejects_up", func(t *testing.T) {
			checkBindingPublicationBodyDrift(t, r, provider, previous, consumer.claim, true)
		}) {
			return
		}
		image := bindingVerificationPreserved(t, r, consumer.claim)
		applied, err := provider.UpByOne(r.ctx)
		require.NoError(t, err)
		require.Equal(t, stage.version, applied.Source.Version)
		userUnblockUpgradeLedger(t, r, provider, stage.version)
		observe(t, r, "re-up", stage.version)
		require.Equal(t, image, bindingVerificationPreserved(t, r, consumer.claim))
		require.Equal(t, bothProducer, readBindingPublicationProducer(t, r))
		require.Equal(t, oid, checkBindingPublicationProducer(t, r, bindingPublicationBothBody))
		checkOlderPublications(t, r)
		checkHistoricalPublicationCommit(t, r, reup, target, 2, true)
		consumer.finish(t, r, reup, true)
		checkOlderPublications(t, r)
		require.Empty(t, bindingPublicationHistory(t, r, legacy.binding))
		t.Logf("server_version_num=%d Gen1=%d FULL=%d after_down=0 after_reapply=%d",
			serverVersion, len(gen1History), len(fullHistory), len(bindingPublicationHistory(t, r, reup.binding)))
	})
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
