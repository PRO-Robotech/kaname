// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type projectPublicationEpoch struct {
	root, account, sum, count int64
	generation                string
}

func readProjectPublicationEpoch(t *testing.T, r protocolRig, account string) projectPublicationEpoch {
	t.Helper()
	var epoch projectPublicationEpoch
	require.NoError(t, r.admin.QueryRow(r.ctx, `
		SELECT (v->>'')::bigint,(v->>'$sum')::bigint,(v->>'$count')::bigint,v->>'$generation',e.revision
		FROM kaname.authority_binding_epoch_read(NULL::text[]) v
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope=$1`, account).
		Scan(&epoch.root, &epoch.sum, &epoch.count, &epoch.generation, &epoch.account))
	return epoch
}

type projectPublicationAttestation struct {
	entry, mode, kind, purpose, profile, xid string
	contract                                 int
}

type projectPublicationTrace struct {
	verificationIntervalTrace
	attestation projectPublicationAttestation
	inspectErr  error
	finalized   int
}

func (trace *projectPublicationTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, verificationEntry) {
		trace.attestation.entry = strings.SplitN(data.SQL, "(", 2)[0]
	}
	return trace.verificationIntervalTrace.TraceQueryStart(ctx, conn, data)
}

func (trace *projectPublicationTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	trace.verificationIntervalTrace.TraceQueryEnd(ctx, conn, data)
	stmt, _ := ctx.Value(verificationTraceKey{}).(string)
	if data.Err != nil || !strings.Contains(stmt, verificationFinalize) {
		return
	}
	trace.finalized++
	proof := &trace.attestation
	trace.inspectErr = conn.QueryRow(ctx, `SELECT contract,mode,kind,purpose,profile,xid
		FROM public.test_project_publication_attestation()`).
		Scan(&proof.contract, &proof.mode, &proof.kind, &proof.purpose, &proof.profile, &proof.xid)
}

func startProjectPublicationSweep(t *testing.T, r protocolRig, claim seed.BindingClaim,
	build func(*testing.T, protocolRig, pgx.QueryTracer) *reconcile.Reconciler,
) *verificationSweep {
	t.Helper()
	tr := &verificationIntervalTrace{at: make(chan verificationStatement), pauses: []string{verificationEntry}}
	engine := build(t, r, tr)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	sweep := &verificationSweep{verificationIntervalTrace: tr, ctx: ctx, done: make(chan struct{})}
	go func() {
		defer close(sweep.done)
		sweep.err = engine.SweepBinding(ctx, claim.ID)
	}()
	t.Cleanup(func() {
		cancel()
		<-sweep.done
	})
	return sweep
}

func TestBindingProjectPublicationWitnessByWriterContract(t *testing.T) {
	for _, profile := range []struct {
		name     string
		contract int
		entry    string
	}{
		{name: "gen1", contract: 1, entry: "SELECT kaname.authority_protocol_enter_typed_v2"},
		{name: "full", contract: 2, entry: "SELECT kaname.authority_protocol_enter_typed_v3"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			if testing.Short() {
				t.Skip("requires PostgreSQL 16")
			}
			r := writerProtocolRig(t)
			target := seedBindingPublicationTarget(t, r, r.a, "full_publication_target", "project")
			publisher := seedBindingPublicationTarget(t, r, r.b, "full_publication_peer", "project")
			build := bindingStageEngine
			if profile.contract == 2 {
				r.repo, _ = fullContractActivate(t, r)
				build = bindingAccountDeltaFullEngine
			} else {
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			var serverVersion int
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion))
			require.Equal(t, 16, serverVersion/10000)

			// Expose only the attestation fields this disposable fixture observes.
			// The trace reads them on the signed publisher connection.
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

			queue, claim := claimVerificationTarget(t, r, target.binding)
			claim.Observation = &seed.BindingObservation{}
			sweep := startProjectPublicationSweep(t, r, claim, build)
			gate := sweep.pause(t)
			require.Equal(t, "global", gate.args[0])
			require.True(t, strings.HasPrefix(gate.sql, profile.entry+"("))
			before := readProjectPublicationEpoch(t, r, r.b)

			publisherUser := "user:" + publisher.user
			publisherProject := "project:" + string(publisher.project)
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, publisher.binding, publisherUser, "v_get", publisherProject))
			publisherTrace := &projectPublicationTrace{}
			require.NoError(t, build(t, r, publisherTrace).SweepBinding(r.ctx, publisher.binding))
			require.NoError(t, publisherTrace.inspectErr)
			require.Equal(t, 1, publisherTrace.finalized)
			proof := publisherTrace.attestation
			require.Equal(t, profile.entry, proof.entry)
			require.Equal(t, profile.contract, proof.contract)
			require.Equal(t, "typed", proof.profile)
			require.Equal(t, "binding", proof.kind)
			require.Equal(t, "participant", proof.purpose)
			require.Equal(t, "global", proof.mode)
			require.NotEmpty(t, proof.xid)
			checkVerificationAccess(t, r, publisher.user, "v_get", publisherProject, "project:"+string(target.project))

			after := readProjectPublicationEpoch(t, r, r.b)
			accountBumps := after.account - before.account
			rootBumps, sumBumps := after.root-before.root, after.sum-before.sum
			require.Equal(t, before.generation, after.generation)
			require.Equal(t, before.count, after.count)
			require.Positive(t, accountBumps)
			require.Zero(t, rootBumps)
			require.Equal(t, accountBumps, sumBumps)

			var active, rejected, tuples, witnesses, completeWitnesses int64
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
				    count(d.*) FILTER (WHERE d.scope=$5 AND d.event_xid=$6::text::xid8 AND d.xmin=x.xid
				        AND d.slot=mod(d.revision,4096) AND d.generation=$7 AND d.revision>$8 AND d.revision<=$9
				        AND cardinality(d.group_ids)=0 AND cardinality(d.effective_group_ids)=0)
				FROM publisher_xmin x LEFT JOIN ONLY kaname_reconcile.binding_publication_delta d ON d.binding_id=$1`,
				publisher.binding, publisher.project, target.project, publisherUser, r.b, proof.xid, after.generation, before.account, after.account).
				Scan(&active, &rejected, &tuples, &witnesses, &completeWitnesses))
			t.Logf("server_version_num=%d contract=%d profile=%s root=%+d account=%+d $sum=%+d active=%d rejected=%d tuples=%d witnesses=%d complete=%d uncovered=%d",
				serverVersion, proof.contract, proof.profile, rootBumps, accountBumps, sumBumps,
				active, rejected, tuples, witnesses, completeWitnesses, accountBumps-completeWitnesses)
			require.EqualValues(t, 2, active, "the own project has two ACTIVE rule projections")
			require.EqualValues(t, 1, rejected)
			require.EqualValues(t, 1, tuples)
			require.Equal(t, witnesses, completeWitnesses)
			require.Equal(t, accountBumps, witnesses)
			verificationAssertUnapplied(t, r, claim)
			close(gate.resume)
			sweep.finish(t, 1, 1, "")
			require.Equal(t, 1, sweep.rebases)
			require.Equal(t, 2, sweep.globalLocks)
			require.Zero(t, sweep.localLocks)
			require.Len(t, claim.Observation.Attempts, 1)
			require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
			t.Logf("censuses=%d rebases=%d conflicts=%d applies=%d",
				sweep.censuses, sweep.rebases, len(sweep.conflicts), sweep.applies)

			own, foreign := "project:"+string(target.project), publisherProject
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", own))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", foreign))
			checkVerificationAccess(t, r, target.user, "v_get", own, foreign)
			var targetRejected int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.access_binding_target_members
				WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='REJECTED'`,
				target.binding, publisher.project).Scan(&targetRejected))
			require.Equal(t, 1, targetRejected)
			verificationFinishClaim(t, r, queue, claim)
		})
	}
}

// A FULL publication of the same binding and an independent binding sharing
// a group dependency are both witnessed. Neither can reuse an obsolete census.
func TestBindingFullPublicationRefusesIntersectingDependencies(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	for _, sameBinding := range []bool{true, false} {
		name := "shared_group"
		if sameBinding {
			name = "same_binding"
		}
		t.Run(name, func(t *testing.T) {
			r := writerProtocolRig(t)
			var target, publisher domain.AccessBindingID
			var group string
			if sameBinding {
				target = seedBindingPublicationTarget(t, r, r.a, "full_same_binding", "project").binding
				publisher = target
			} else {
				group = stageSeedGroups(t, r, r.a, 1, "full-shared-footprint")[0]
				target = stageBinding(t, r, r.a, false)
				publisher = seedBindingPublicationTarget(t, r, r.b, "full_foreign_group", "group").binding
			}
			r.repo, _ = fullContractActivate(t, r)
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			queue, claim := claimVerificationTarget(t, r, target)
			sweep := startProjectPublicationSweep(t, r, claim, bindingAccountDeltaFullEngine)
			gate := sweep.pause(t)
			require.Contains(t, gate.sql, "SELECT kaname.authority_protocol_enter_typed_v3(")
			require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(r.ctx, publisher))
			var witnesses int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*)
				FROM ONLY kaname_reconcile.binding_publication_delta d
				WHERE d.binding_id=$1 AND ($2='' OR (d.scope='' AND $2=ANY(d.group_ids)))`, publisher, group).Scan(&witnesses))
			require.Positive(t, witnesses)
			verificationAssertUnapplied(t, r, claim)
			close(gate.resume)
			conflict := verificationRebase
			if sameBinding {
				conflict = inviteRebaseCall
			}
			sweep.finish(t, 2, 1, conflict)
			verificationFinishClaim(t, r, queue, claim)
			t.Logf("witnesses=%d censuses=%d conflicts=%d applies=%d", witnesses, sweep.censuses, len(sweep.conflicts), sweep.applies)
		})
	}
}

func TestBindingFullPublicationMixedInterval(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	target := seedBindingPublicationTarget(t, r, r.a, "full_mixed_target", "project")
	publisher := seedBindingPublicationTarget(t, r, r.b, "full_mixed_peer", "project")
	r.repo, _ = fullContractActivate(t, r)
	admission, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	f := bindingLocalEpochFixture{
		sevenCRUDPublicWorld: sevenCRUDPublicWorld{r: r, ctx: r.ctx},
		store:                kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(admission),
		id:                   target.binding,
	}
	peer := verificationPeer(t, f, 200)
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startProjectPublicationSweep(t, r, claim, bindingAccountDeltaFullEngine)
	gate := sweep.pause(t)
	require.Contains(t, gate.sql, "SELECT kaname.authority_protocol_enter_typed_v3(")
	before := readProjectPublicationEpoch(t, r, r.b)
	require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(r.ctx, publisher.binding))
	after := readProjectPublicationEpoch(t, r, r.b)
	require.Greater(t, after.account, before.account)
	require.Len(t, bindingPublicationHistory(t, r, publisher.binding), int(after.account-before.account))
	project := verificationRegister(t, f, "full-mixed")
	registered, ordinary := f.revisions(t)
	require.Greater(t, registered, after.root)
	var registrations int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta
		WHERE previous_revision=$1 AND revision=$2`, after.root, registered).Scan(&registrations))
	require.Equal(t, 1, registrations)
	confirmVerificationPeer(t, f, peer)
	verified, currentOrdinary := f.revisions(t)
	require.Equal(t, registered+1, verified)
	require.Equal(t, ordinary+1, currentOrdinary)
	require.Equal(t, 1, verificationWitnessCount(t, r, registered, verified))

	close(gate.resume)
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
	verificationFinishClaim(t, r, queue, claim)
	var requested int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1`, target.binding).Scan(&requested))
	require.Equal(t, claim.Generation+1, requested)
	followOn, err := claimDeltaTarget(t, r, queue, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, requested, followOn.Generation)
	require.NoError(t, bindingAccountDeltaFullEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, followOn), target.binding))
	verificationFinishClaim(t, r, queue, followOn)
	var rejected int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.access_binding_target_members
		WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='REJECTED'`, target.binding, project).Scan(&rejected))
	require.Equal(t, 1, rejected)
	checkVerificationAccess(t, r, target.user, "v_get", "project:"+string(target.project), "project:"+project)
	t.Logf("FULL publications=%d registration=%d verification=1, one census and durable follow-on", after.account-before.account, registrations)
}
