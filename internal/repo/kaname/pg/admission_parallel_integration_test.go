// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type parallelAdmissionBarrier struct {
	regStore
	applied  chan kaname.RegistrationCandidate
	resume   chan struct{}
	storeErr error
}

func (s *parallelAdmissionBarrier) RunRegistrationWrite(ctx context.Context, body func(context.Context, registration.Writer) error) error {
	s.storeErr = s.regStore.RunRegistrationWrite(ctx, func(ctx context.Context, writer registration.Writer) error {
		if err := body(ctx, writer); err != nil {
			return err
		}
		candidate, _ := kaname.RegistrationCandidateFromContext(ctx)
		select {
		case s.applied <- candidate:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-s.resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	return s.storeErr
}

type parallelAdmissionResult struct {
	out      registration.Output
	err      error
	storeErr error
}

func startParallelAdmission(t *testing.T, ctx context.Context, r protocolRig, store *kanamepg.RegistrationStore, email string) (*parallelAdmissionBarrier, <-chan parallelAdmissionResult) {
	t.Helper()
	barrier := &parallelAdmissionBarrier{
		regStore: regStore{inner: store}, applied: make(chan kaname.RegistrationCandidate, 1), resume: make(chan struct{}),
	}
	reg, _, _ := admissionRegistrar(t, r, barrier)
	result := make(chan parallelAdmissionResult, 1)
	go func() {
		out, err := reg.Execute(ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		result <- parallelAdmissionResult{out, err, barrier.storeErr}
	}()
	return barrier, result
}

func waitParallelAdmissionApplied(t *testing.T, name string, barrier *parallelAdmissionBarrier, result <-chan parallelAdmissionResult) kaname.RegistrationCandidate {
	t.Helper()
	select {
	case candidate := <-barrier.applied:
		require.NotEmpty(t, candidate.UserID)
		return candidate
	case ended := <-result:
		t.Fatalf("%s registration exited before its transaction barrier: %v (%v)", name, ended.err, ended.storeErr)
	case <-time.After(8 * time.Second):
		t.Fatalf("%s registration did not reach its transaction barrier", name)
	}
	return kaname.RegistrationCandidate{}
}

func finishParallelAdmission(t *testing.T, ctx context.Context, barrier *parallelAdmissionBarrier, result <-chan parallelAdmissionResult) registration.Output {
	t.Helper()
	close(barrier.resume)
	select {
	case ended := <-result:
		require.NoError(t, ended.err, "store: %v", ended.storeErr)
		return ended.out
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return registration.Output{}
	}
}

func TestParallelHumanRegistrationIndependentApply(t *testing.T) {
	for _, profile := range []string{"gen1-enrolled", "full"} {
		t.Run(profile, func(t *testing.T) {
			var r protocolRig
			var store *kanamepg.RegistrationStore
			var gen1World sevenCRUDPublicWorld
			if profile == "gen1-enrolled" {
				world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
				gen1World = world
				r = world.r
				projects, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seat, r.bundle)
				require.NoError(t, err)
				require.NotNil(t, projects)
				store = personalBootstrapRegistrationStore(t, r, seat)
			} else {
				r = writerProtocolRig(t)
				repo, _ := fullContractActivate(t, r)
				participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, repo, r.bundle)
				require.NoError(t, err)
				store = kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
			}

			ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
			defer cancel()
			var baseline int64
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&baseline))
			emailDomain := "@example.invalid"
			firstCtx, firstTiming := kaname.WithRegistrationTiming(ctx)
			first, firstResult := startParallelAdmission(t, firstCtx, r, store, "parallel-a-"+ids.NewID("tst")+emailDomain)
			waitParallelAdmissionApplied(t, "first", first, firstResult)
			var locks, clusterCarriers, clusterLedger string
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
				(SELECT coalesce(string_agg(l.mode,','),'') FROM pg_locks l
				  WHERE l.locktype='advisory' AND l.classid=1262569283::oid AND l.objid=0 AND l.objsubid=2 AND l.granted
				  AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())),
				(SELECT coalesce(string_agg(id||':'||coalesce(role_id,'direct')||':'||status,','),'') FROM kaname.access_bindings WHERE resource_type='cluster'),
				(SELECT coalesce(string_agg(binding_id,','),'') FROM kaname.access_binding_emitted_tuples WHERE object='cluster:cluster_root')`).Scan(&locks, &clusterCarriers, &clusterLedger))
			require.Equal(t, "ShareLock", locks, "cluster carriers=%s ledger=%s", clusterCarriers, clusterLedger)
			second, secondResult := startParallelAdmission(t, ctx, r, store, "parallel-b-"+ids.NewID("tst")+emailDomain)
			// The first transaction remains uncommitted with every registration
			// effect already written. The second must independently reach the
			// same barrier through the real public registration adapter.
			waitParallelAdmissionApplied(t, "second", second, secondResult)

			var beforeCommit int64
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&beforeCommit))
			require.Equal(t, baseline, beforeCommit)
			a := finishParallelAdmission(t, ctx, first, firstResult)
			require.Equal(t, 1, firstTiming.AttemptCount)
			require.Len(t, firstTiming.Attempts, 1)
			measured := firstTiming.Attempts[0]
			require.Equal(t, kaname.RegistrationCommitAcknowledged, measured.CommitResult)
			require.Zero(t, measured.P10R1)
			for _, phase := range []string{"open", "pool_and_begin", "parallel_entry", "apply", "bootstrap_prepare", "seal", "commit"} {
				require.Contains(t, measured.PhasesNS, phase)
			}
			require.NotContains(t, measured.PhasesNS, "global_entry")
			var afterFirst int64
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&afterFirst))
			b := finishParallelAdmission(t, ctx, second, secondResult)
			var afterBoth int64
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&afterBoth))
			require.Greater(t, afterFirst, baseline)
			require.Equal(t, afterFirst-baseline, afterBoth-afterFirst, "each registration publishes its root epoch increments")
			require.NotEqual(t, a.View.User.ID, b.View.User.ID)
			require.NotEqual(t, a.View.User.AccountID, b.View.User.AccountID)
			admissionAssertBootstrap(t, r, a.View.User.ID)
			admissionAssertBootstrap(t, r, b.View.User.ID)
			if profile == "gen1-enrolled" {
				requirePersonalBootstrapRegistration(t, gen1World, a)
				requirePersonalBootstrapRegistration(t, gen1World, b)
			}
		})
	}
}

func TestParallelHumanRegistrationSameAddress(t *testing.T) {
	w, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := w.r
	store := personalBootstrapRegistrationStore(t, r, seat)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	address := "parallel-shared-" + ids.NewID("tst") + "@example.invalid"
	first, firstResult := startParallelAdmission(t, ctx, r, store, address)
	waitParallelAdmissionApplied(t, "first", first, firstResult)
	second, secondResult := startParallelAdmission(t, ctx, r, store, strings.ToUpper(address))

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var blocked bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM pg_locks h JOIN pg_locks w
			  ON (h.locktype,h.database,h.classid,h.objid,h.objsubid)=(w.locktype,w.database,w.classid,w.objid,w.objsubid)
			WHERE h.locktype='advisory' AND h.classid=1262569343::oid AND h.objsubid=2
			  AND h.objid=(hashtext('email:'||lower($1))::bigint & 4294967295)::oid
			  AND EXISTS(SELECT FROM pg_locks v1 WHERE v1.pid=h.pid AND v1.locktype='advisory'
			    AND v1.classid=1262569340 AND v1.objid=h.objid AND v1.objsubid=2 AND v1.granted)
			  AND h.granted AND NOT w.granted AND h.pid=ANY(pg_blocking_pids(w.pid)))`, address).Scan(&blocked)
		if err != nil {
			c.Errorf("reading registration wait: %v", err)
		}
		if !blocked {
			c.Errorf("the second registration is not waiting on the same address")
		}
	}, 8*time.Second, 20*time.Millisecond)

	created := finishParallelAdmission(t, ctx, first, firstResult)
	select {
	case <-second.applied:
		t.Fatal("two registration bodies succeeded for the same address")
	case ended := <-secondResult:
		require.ErrorIs(t, ended.err, registration.ErrRefused, "store: %v", ended.storeErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requirePersonalBootstrapRegistration(t, w, created)
	var identities, credentials, sessions int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*),
		(SELECT count(*) FROM kaname.user_login_methods m JOIN kaname.users u ON m.user_id=u.id WHERE lower(u.email)=lower($1)),
		(SELECT count(*) FROM kaname.human_sessions s JOIN kaname.users u ON s.user_id=u.id WHERE lower(u.email)=lower($1))
		FROM kaname.users WHERE lower(email)=lower($1)`, address).Scan(&identities, &credentials, &sessions))
	require.Equal(t, [3]int{1, 1, 1}, [3]int{identities, credentials, sessions})
}

func TestParallelHumanRegistrationOverlapsIndependentAccountWriter(t *testing.T) {
	w, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := w.r
	store := personalBootstrapRegistrationStore(t, r, seat)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	first, firstResult := startParallelAdmission(t, ctx, r, store, "parallel-other-"+ids.NewID("tst")+"@example.invalid")
	candidate := waitParallelAdmissionApplied(t, "first", first, firstResult)

	accountWriter := make(chan error, 1)
	group := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.b), Name: "parallel-control"}
	go func() {
		tx, err := r.repo.ParticipantAuthorityWriter(ctx, r.intent(r.b))
		if err == nil {
			defer policyFixtureRollback(tx)
			_, err = tx.GroupsW().Insert(ctx, group)
			if err == nil {
				err = tx.Commit(ctx)
			}
		}
		accountWriter <- err
	}()

	// This writer has a real account fence and writes only its own account.
	// It must commit before the fresh transaction releases its barrier.
	select {
	case err := <-accountWriter:
		require.NoError(t, err)
	case <-time.After(8 * time.Second):
		t.Fatal("a different account's writer could not commit during registration")
	}
	// A membership write in that same other account does depend on the
	// registration when it addresses this candidate. Its deferred FK alone
	// would let the INSERT execute before the identity commit.
	dependent := make(chan error, 1)
	go func() {
		tx, err := r.runtime.Begin(ctx)
		if err == nil {
			defer tx.Rollback(context.WithoutCancel(ctx))
			intent := r.intent(r.b)
			intent.Kind = kaname.AuthorityMembership
			_, err = protocolEnter(ctx, tx, intent, "participant")
			if err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO kaname.memberships(id,account_id,user_id,state)
					VALUES(kaname.membership_mirror_id($1,$2),$2,$1,'ACTIVE')`, candidate.UserID, r.b)
			}
		}
		dependent <- err
	}()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var blocked bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM pg_locks h JOIN pg_locks w
			  ON (h.locktype,h.database,h.classid,h.objid,h.objsubid)=(w.locktype,w.database,w.classid,w.objid,w.objsubid)
			WHERE h.locktype='advisory' AND h.classid=1262569342::oid AND h.objsubid=2
			  AND h.objid=(hashtext('user:'||$1)::bigint & 4294967295)::oid
			  AND h.granted AND NOT w.granted AND h.pid=ANY(pg_blocking_pids(w.pid)))`, candidate.UserID).Scan(&blocked)
		if err != nil {
			c.Errorf("reading membership wait: %v", err)
		}
		if !blocked {
			c.Errorf("the membership writer is not waiting on the new person's source key")
		}
	}, 8*time.Second, 20*time.Millisecond)

	created := finishParallelAdmission(t, ctx, first, firstResult)
	select {
	case err := <-dependent:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requirePersonalBootstrapRegistration(t, w, created)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.groups WHERE id=$1 AND account_id=$2`, group.ID, group.AccountID))
}

func TestParallelHumanRegistrationRechecksConcurrentInviteRemoval(t *testing.T) {
	address := domain.Email("parallel-pending-" + ids.NewID("tst") + "@example.invalid")
	var pending domain.UserID
	w, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		var inviter string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&inviter))
		pending = seedInviteRenewalTarget(t, r, address, time.Now().Add(time.Hour), inviter, r.a)
	})
	r := w.r
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	store := personalBootstrapRegistrationStore(t, r, seat)

	remove, err := r.repo.ParticipantAuthorityWriter(ctx, kaname.AuthorityWriteIntent{
		Kind: kaname.AuthorityIdentity, Bundle: r.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal},
	})
	require.NoError(t, err)
	defer policyFixtureRollback(remove)
	removed, err := remove.UsersW().RemoveMembership(ctx, pending, domain.AccountID(r.a))
	require.NoError(t, err)
	require.True(t, removed)
	registrationCtx, timing := kaname.WithRegistrationTiming(ctx)
	reg, outcome := startParallelAdmission(t, registrationCtx, r, store, string(address))

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var blocked bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM pg_locks h JOIN pg_locks w
			  ON (h.locktype,h.database,h.classid,h.objid,h.objsubid)=(w.locktype,w.database,w.classid,w.objid,w.objsubid)
			WHERE h.locktype='advisory' AND h.classid=1262569283::oid AND h.objid=0::oid AND h.objsubid=2
			  AND h.mode='ExclusiveLock' AND w.mode='ShareLock'
			  AND h.granted AND NOT w.granted AND h.pid=ANY(pg_blocking_pids(w.pid)))`).Scan(&blocked)
		if err != nil {
			c.Errorf("reading invitation source wait: %v", err)
		}
		if !blocked {
			c.Errorf("registration is not waiting for the concurrent invitation removal")
		}
	}, 8*time.Second, 20*time.Millisecond)
	require.NoError(t, remove.Commit(ctx))

	select {
	case <-reg.applied:
		t.Fatal("registration wrote a login for the removed invitation")
	case ended := <-outcome:
		require.ErrorIs(t, ended.err, registration.ErrRefused)
		require.ErrorIs(t, ended.storeErr, iamerr.ErrInviteExpired)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Equal(t, 1, timing.AttemptCount)
	require.Len(t, timing.Attempts, 1)
	measured := timing.Attempts[0]
	require.Equal(t, 1, measured.P10R1)
	for _, phase := range []string{"open", "pool_and_begin", "parallel_entry", "entry_rollback", "global_entry", "apply", "cleanup"} {
		require.Contains(t, measured.PhasesNS, phase)
	}
	require.NotContains(t, measured.PhasesNS, "commit")
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.users
		WHERE id=$1 AND email=$2 AND invite_status='PENDING' AND invite_expires_at<=clock_timestamp()`, pending, address))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts WHERE owner_user_id=$1`, pending))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.user_login_methods WHERE user_id=$1`, pending))
}

func TestParallelHumanRegistrationRefusesMissingSourceGuard(t *testing.T) {
	r := writerProtocolRig(t)
	repo, _ := fullContractActivate(t, r)
	participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, repo, r.bundle)
	require.NoError(t, err)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	_, err = r.admin.Exec(r.ctx, `ALTER TABLE kaname.access_bindings DISABLE TRIGGER zzz_parallel_registration_point`)
	require.NoError(t, err)

	address := "parallel-incomplete-" + ids.NewID("tst") + "@example.invalid"
	barrier, result := startParallelAdmission(t, r.ctx, r, store, address)
	select {
	case <-barrier.applied:
		t.Fatal("registration advanced without the source guard")
	case ended := <-result:
		var pgErr *pgconn.PgError
		require.ErrorAs(t, ended.storeErr, &pgErr)
		require.Equal(t, "P1036", pgErr.Code)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	var count int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.users WHERE email=$1`, address).Scan(&count))
	require.Zero(t, count)
}

func TestParallelHumanRegistrationMigrationRoundTrip(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_parallel_registration.sql")
	ctx, pool, _ := authorityTestDB(t, stage)
	db := stdlib.OpenDB(*pool.Config().ConnConfig)
	defer db.Close()
	provider := stagedMigrationProvider(t, db, migrations.FS)
	before, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, before)
	_, err = provider.Down(ctx)
	require.NoError(t, err)
	var exists bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT to_regprocedure('kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)') IS NOT NULL`).Scan(&exists))
	require.False(t, exists)
	rolledBack, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, previous, rolledBack)
	_, err = provider.UpTo(ctx, stage.version)
	require.NoError(t, err)
	after, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, after)
}

// legacyAdmissionStore enters the previous client path. That client has no
// fresh registration candidate to advertise when opening its transaction.
type legacyAdmissionStore struct {
	regStore
	open context.Context
}

func (s legacyAdmissionStore) RunRegistrationWrite(_ context.Context, body func(context.Context, registration.Writer) error) error {
	return s.regStore.RunRegistrationWrite(s.open, body)
}

func TestParallelHumanRegistrationPreservesPreviousClient(t *testing.T) {
	for _, want := range []personalContractDigests{
		{"20261228044256", 20261228044256,
			"4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09",
			"f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4",
			"ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061"},
		{"current", 0,
			"17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015",
			"21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598",
			"d6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c"},
	} {
		t.Run(want.name, func(t *testing.T) { checkPersonalRegistrationClients(t, want) })
	}
}

type personalContractDigests struct {
	name                          string
	version                       int64
	issuer, project, dependencies string
}

func checkPersonalRegistrationClients(t *testing.T, want personalContractDigests) {
	t.Helper()
	var stages []migrationStage
	if want.version > 0 {
		stages = []migrationStage{{source: migrations.FS, version: want.version}}
	}
	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil, stages...)
	r := world.r
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()

	// These are the functions checked by the previous client at startup.
	var issuer, project, dependencies string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc
		 WHERE oid='kaname.authority_personal_bootstrap_ready_v1()'::regprocedure),
		(SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc
		 WHERE oid='kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure),
		(SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc
		 WHERE oid='kaname._authority_project_create_gen1_dependencies_v1(oid)'::regprocedure)`).Scan(&issuer, &project, &dependencies))
	require.Equal(t, want.issuer, issuer)
	require.Equal(t, want.project, project)
	require.Equal(t, want.dependencies, dependencies)

	projects, err := kanamepg.NewStagedProjectCreation(ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, projects)
	store := personalBootstrapRegistrationStore(t, r, seat)
	legacy, _, _ := admissionRegistrar(t, r, legacyAdmissionStore{regStore{inner: store}, ctx})
	out, err := legacy.Execute(ctx, registration.Input{
		Email: "personal-v1-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
	})
	require.NoError(t, err)
	admissionAssertBootstrap(t, r, out.View.User.ID)

	next, result := startParallelAdmission(t, ctx, r, store, "personal-v2-"+ids.NewID("tst")+"@example.invalid")
	waitParallelAdmissionApplied(t, "new client", next, result)
	admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, next, result).View.User.ID)
}

func TestParallelHumanRegistrationDoesNotGrantGlobalAdmission(t *testing.T) {
	world, _, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := world.r
	var public bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
		has_function_privilege(current_user,'kaname.authority_protocol_attestation()','EXECUTE')`).Scan(&public))
	require.False(t, public)
	// The test observer returns the mode alone without opening the private
	// proof or changing the verified runtime role's grants on that proof.
	_, err := r.admin.Exec(r.ctx, `CREATE FUNCTION kaname.test_registration_mode() RETURNS text
		LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
		SELECT kaname.authority_protocol_attestation()->>'mode'
		$$;
		REVOKE ALL ON FUNCTION kaname.test_registration_mode() FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION kaname.test_registration_mode() TO `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)

	tx, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	defer tx.Rollback(r.ctx)

	identity := r.bundle.Identity()
	var admitted time.Time
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.authority_parallel_registration_enter_v1($1,$2,$3,$4,$5,$6,1)`,
		ids.NewID(domain.PrefixUser), "unsigned-bootstrap-"+ids.NewID("tst")+"@example.invalid",
		domain.NewOwnLaneSubject(), identity.ModelID, identity.CatalogID, identity.ProjectorVersion).Scan(&admitted))
	require.False(t, admitted.IsZero())

	var mode string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.test_registration_mode()`).Scan(&mode))
	require.Equal(t, "registration", mode)

	for _, statement := range []string{
		`SELECT kaname._authority_parallel_registration_legacy_step_v2('{}'::jsonb)`,
		`SELECT * FROM kaname.authority_parallel_personal_insert_account_v2('','','','{}','',now())`,
		`SELECT * FROM kaname.authority_parallel_personal_insert_project_v2('','','','','{}',now())`,
		`UPDATE pg_temp.kaname_parallel_registration SET legacy_step='account'`,
	} {
		sub, err := tx.Begin(r.ctx)
		require.NoError(t, err)
		_, err = sub.Exec(r.ctx, statement)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
		require.NoError(t, sub.Rollback(r.ctx))
	}
}

func TestParallelHumanRegistrationAcrossSchemaChange(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_parallel_registration.sql")
	prior := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, prior)
	repo, _ := fullContractActivate(t, r)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	provider := historicalMigrationProvider(t, r, prior)

	newStore := func() *kanamepg.RegistrationStore {
		p, err := kanamepg.NewHumanAdmissionParticipant(ctx, repo, r.bundle)
		require.NoError(t, err)
		return kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(p)
	}
	register := func(store *kanamepg.RegistrationStore, prefix string) {
		t.Helper()
		reg, _, _ := admissionRegistrar(t, r, regStore{inner: store})
		out, err := reg.Execute(ctx, registration.Input{
			Email: prefix + "-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
		})
		require.NoError(t, err)
		admissionAssertBootstrap(t, r, out.View.User.ID)
	}

	existing := newStore()
	register(existing, "before-upgrade")
	_, err := provider.UpTo(ctx, stage.version)
	require.NoError(t, err)
	register(existing, "retained-after-upgrade")

	updated := newStore()
	register(updated, "current-schema")
	t.Run("missing-v1-entry", func(t *testing.T) {
		const args = "(text,text,text,text,text,text,integer)"
		_, err := r.admin.Exec(ctx, "ALTER FUNCTION kaname.authority_parallel_registration_enter_v1"+args+" RENAME TO test_missing_v1")
		require.NoError(t, err)
		defer func() {
			_, err := r.admin.Exec(ctx, "ALTER FUNCTION kaname.test_missing_v1"+args+" RENAME TO authority_parallel_registration_enter_v1")
			require.NoError(t, err)
		}()
		participant, err := kanamepg.NewHumanAdmissionParticipant(ctx, repo, r.bundle)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.Nil(t, participant)

		address := "missing-v1-" + ids.NewID("tst") + "@example.invalid"
		barrier, result := startParallelAdmission(t, ctx, r, updated, address)
		close(barrier.resume)
		select {
		case outcome := <-result:
			require.Error(t, outcome.err)
			require.ErrorIs(t, outcome.storeErr, kaname.ErrSemanticIdentityUnavailable)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		var created bool
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.users WHERE email=$1)", address).Scan(&created))
		require.False(t, created)
	})
	_, err = provider.Down(ctx)
	require.NoError(t, err)
	register(existing, "retained-after-downgrade")
	register(updated, "updated-after-downgrade")
}
