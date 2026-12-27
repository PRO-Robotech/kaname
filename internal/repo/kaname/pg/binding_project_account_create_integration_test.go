// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBindingProjectAccountCreateKeepsIndependentSweep(t *testing.T) {
	for _, full := range []bool{false, true} {
		profile := "Gen1"
		if full {
			profile = "FULL"
		}
		t.Run(profile, func(t *testing.T) {
			t.Run("deferred_owner", func(t *testing.T) { testBindingProjectAccountCreate(t, full, false) })
			t.Run("inline_owner", func(t *testing.T) { testBindingProjectAccountCreate(t, full, true) })
		})
	}
}

type createdOwnerOutcome struct {
	binding domain.AccessBindingID
	err     error
}

type observedOwnerReconciler struct {
	engine  accountapp.OwnerBindingReconciler
	results chan createdOwnerOutcome
}

func (r observedOwnerReconciler) ReconcileBinding(ctx context.Context, id domain.AccessBindingID) error {
	err := r.engine.ReconcileBinding(ctx, id)
	r.results <- createdOwnerOutcome{binding: id, err: err}
	return err
}

func testBindingProjectAccountCreate(t *testing.T, full, inline bool) {
	const foreignProjects = 259
	// All four commits land after the same global census.
	const creations = 4
	var target bindingPublicationTarget
	var creators [creations]string
	populate := func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "account_create_sweep", "project")
		for i := range creators {
			creators[i], _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("sweep%02d", i))
		}
		projectIDs := make([]string, foreignProjects)
		for i := range projectIDs {
			projectIDs[i] = ids.NewID(domain.PrefixProject)
		}
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.projects(id,account_id,name)
			SELECT id,$1,'sweep-foreign-'||n FROM unnest($2::text[]) WITH ORDINALITY AS p(id,n)`, r.b, projectIDs)
		require.NoError(t, err)
	}
	var w sevenCRUDPublicWorld
	var seat *kanamepg.Repository
	if full {
		w = sevenCRUDPublicFixture(t, "account.create", "", func(w *sevenCRUDPublicWorld) { populate(w.r) })
		w.r.repo = w.full
	} else {
		w, seat, _ = personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) { populate(r) })
	}
	base := context.WithoutCancel(w.ctx)
	r := bindingFunctionalRequestRig(t, w.r, base)
	var postgresMajor int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&postgresMajor))
	require.Equal(t, 16, postgresMajor)
	own := "project:" + string(target.project)

	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
	members, audits := projectAccountCreateRejections(t, r, target.binding, nil)
	require.Equal(t, foreignProjects, members)
	require.Equal(t, foreignProjects, audits)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", own))

	r = bindingFunctionalRequestRig(t, r, base)
	w.r, w.ctx = r, r.ctx
	w.ops = operations.NewRepo(r.runtime, "kaname")
	// Exercise both orders of publication. If the process terminates after
	// the account commit, another worker has to reconcile the owner later.
	owner := observedOwnerReconciler{engine: engine, results: make(chan createdOwnerOutcome, creations)}
	create := accountapp.NewCreateAccountUseCase(r.repo, w.ops).RequireAccountCreationAuthority().WithRelationStore(w.door, nil)
	if inline {
		create.WithReconciler(owner)
	}
	if full {
		create.WithAccountCreateWriter(w.factory)
	} else {
		command, err := kanamepg.NewStagedAccountCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, command)
		create.WithAccountCreationCommand(command)
	}
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	decisions := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	get := accountapp.NewGetAccountUseCase(decisions.PublicViews(r.repo)).WithRelationStore(decisions)
	handler := accountapp.NewHandler(create, nil, nil, get, nil)
	readCreatedAccount := func(creator, accountID string, created *iamv1.Account) {
		t.Helper()
		read, err := handler.Get(declarerCtx(r.ctx, creator), &iamv1.GetAccountRequest{AccountId: accountID})
		require.NoError(t, err)
		require.Equal(t, accountID, read.GetId())
		require.Equal(t, creator, read.GetOwnerUserId())
		require.True(t, proto.Equal(created, read), "Account.Get must return the account in the completed operation")
	}
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startProjectAccountCreateSweep(t, r, claim, 1, full)
	projectIDs := make([]string, 0, creations)
	type deferredOwnerRead struct {
		binding   domain.AccessBindingID
		creator   string
		accountID string
		created   *iamv1.Account
	}
	var deferred []deferredOwnerRead
	barrier := sweep.pause(t)
	require.Equal(t, "global", barrier.args[0])
	require.Equal(t, 1, sweep.censuses)
	for i, creator := range creators {
		before := readProjectAccountCreateEpochs(t, r)
		op, err := handler.Create(declarerCtx(r.ctx, creator), &iamv1.CreateAccountRequest{
			Name: fmt.Sprintf("sweep-independent-account-%d", i),
		})
		require.NoError(t, err)
		require.NotNil(t, op)
		done := sevenCRUDOwnOperation(t, w, op.GetId())
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
		meta := accountCreateGrantMetadata(t, done)
		require.NotEmpty(t, meta.GetAccountId())
		require.NotEmpty(t, meta.GetDefaultProjectId())
		created := new(iamv1.Account)
		require.NoError(t, done.Response.UnmarshalTo(created))
		require.Equal(t, meta.GetAccountId(), created.GetId())
		projectIDs = append(projectIDs, meta.GetDefaultProjectId())
		after := readProjectAccountCreateEpochs(t, r)
		checkProjectAccountCreateCommit(t, r, creator, meta, i+1, before, after)
		checkVerificationAccess(t, r, creator, "v_delete", "account:"+meta.GetAccountId(), "account:"+r.a)
		verificationAssertUnapplied(t, r, claim)
		var ownerID domain.AccessBindingID
		var initial, current, publications int64
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT d.keys[4],d.account_revision,e.revision,
            (SELECT count(*) FROM ONLY kaname_reconcile.binding_publication_delta p
              WHERE p.scope=e.scope AND p.binding_id=d.keys[4] AND p.generation=d.generation
                AND p.revision>d.account_revision AND p.revision<=e.revision
                AND p.xmin=mod(p.event_xid::text::numeric,4294967296)::text::xid)
            FROM ONLY kaname_reconcile.binding_account_create_delta d
            JOIN ONLY kaname.authority_binding_epoch e ON e.scope=d.keys[2]
            JOIN ONLY kaname.accounts a ON a.id=e.scope AND d.xmin=a.xmin
            JOIN ONLY kaname.users u ON u.id=d.keys[1] AND u.account_id=d.keys[5]
            WHERE d.keys[1]=$1 AND d.keys[2]=$2 AND d.keys[3]=$3 AND EXISTS(SELECT FROM ONLY kaname.access_bindings b WHERE b.id=d.keys[4] AND b.resource_id=a.id AND b.xmin=a.xmin)
              AND e.generation=d.event_xid::text`,
			creator, meta.GetAccountId(), meta.GetDefaultProjectId()).Scan(&ownerID, &initial, &current, &publications))
		if full {
			require.EqualValues(t, 6, initial)
		} else {
			require.EqualValues(t, 5, initial)
		}
		require.Equal(t, initial+publications, current)
		if inline {
			select {
			case result := <-owner.results:
				require.Equal(t, ownerID, result.binding)
				require.NoError(t, result.err)
			default:
				t.Fatal("owner reconciliation was skipped")
			}
			require.Positive(t, publications)
			readCreatedAccount(creator, meta.GetAccountId(), created)
		} else {
			require.Zero(t, publications)
			deferred = append(deferred, deferredOwnerRead{binding: ownerID, creator: creator, accountID: meta.GetAccountId(), created: created})
		}
	}
	close(barrier.resume)
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	require.Equal(t, 2, sweep.globalLocks)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
	var requested int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1", target.binding).Scan(&requested))
	require.Equal(t, claim.Generation+1, requested)
	verificationFinishClaim(t, r, queue, claim)
	for _, owner := range deferred {
		require.NoError(t, engine.ReconcileBinding(r.ctx, owner.binding))
		readCreatedAccount(owner.creator, owner.accountID, owner.created)
	}
	unjudgedMembers, unjudgedAudits := projectAccountCreateRejections(t, r, target.binding, projectIDs)
	require.Zero(t, unjudgedMembers)
	require.Zero(t, unjudgedAudits)
	for _, projectID := range projectIDs {
		foreign := "project:" + projectID
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", foreign))
		checkVerificationAccess(t, r, target.user, "v_get", own, foreign)
	}
	// ACK cannot absorb the pending generation, which has to visit all
	// four new projects and record their containment decisions exactly once.
	follow, err := claimDeltaTarget(t, r, queue, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, follow.ID)
	require.Equal(t, requested, follow.Generation)
	require.NotEqual(t, claim.Token, follow.Token)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, follow), target.binding))
	verificationFinishClaim(t, r, queue, follow)
	newMembers, newAudits := projectAccountCreateRejections(t, r, target.binding, projectIDs)
	require.Equal(t, creations, newMembers)
	require.Equal(t, creations, newAudits)
	for _, projectID := range projectIDs {
		checkVerificationAccess(t, r, target.user, "v_get", own, "project:"+projectID)
	}
	t.Logf("fresh_census_rejections=%d fresh_census_rejection_audits=%d successful_acknowledgments=2", newMembers, newAudits)
}

type projectAccountCreateEpochs struct {
	generation                 string
	root, ordinary, sum, count int64
}

func readProjectAccountCreateEpochs(t *testing.T, r protocolRig) projectAccountCreateEpochs {
	t.Helper()
	var e projectAccountCreateEpochs
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH epoch AS (SELECT kaname.authority_binding_epoch_read(NULL::text[]) v)
		SELECT v->>'$generation',(v->>'')::bigint,o.revision,(v->>'$sum')::bigint,(v->>'$count')::bigint
		FROM epoch CROSS JOIN ONLY kaname_reconcile.binding_ordinary_root_epoch o WHERE o.singleton`).Scan(
		&e.generation, &e.root, &e.ordinary, &e.sum, &e.count))
	return e
}

func checkProjectAccountCreateCommit(t *testing.T, r protocolRig, creator string, meta *iamv1.CreateAccountMetadata, attempt int, before, after projectAccountCreateEpochs) {
	t.Helper()
	var accountEpoch, created, journalRows, sealed, published, verified int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT e.revision,
		(SELECT count(*) FROM ONLY kaname.audit_outbox c JOIN ONLY kaname.audit_outbox g
		 ON g.event_type='iam.access_binding.granted' AND g.tenant_account_id=a.id AND g.xmin=a.xmin
		  AND g.event_payload->>'binding_id'=b.id AND g.event_payload->>'actor'=$3
		 WHERE c.event_type='iam.account.created' AND c.tenant_account_id=a.id AND c.xmin=a.xmin
		  AND c.event_payload->>'resource_id'=a.id AND c.event_payload->>'actor'=$3),
		(SELECT count(*) FROM ONLY kaname.resource_journal j
		 WHERE j.resource_kind='account' AND j.resource_id=a.id AND j.event_type='CREATED' AND j.xmin=a.xmin),
		(SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta d WHERE d.keys[2]=a.id),
		(SELECT count(*) FROM ONLY kaname_reconcile.binding_publication_delta d WHERE d.xmin=a.xmin),
		(SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta d WHERE d.xmin=a.xmin)
		FROM ONLY kaname.accounts a JOIN ONLY kaname.projects p ON p.id=$2 AND p.account_id=a.id AND p.name='default' AND p.xmin=a.xmin
		JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id AND b.role_id=$4
		 AND b.status='ACTIVE' AND b.deletion_protection AND b.subject_id=$3 AND b.xmin=a.xmin
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id
		WHERE a.id=$1 AND a.owner_user_id=$3`,
		meta.GetAccountId(), meta.GetDefaultProjectId(), creator, domain.OwnerRoleID).Scan(
		&accountEpoch, &created, &journalRows, &sealed, &published, &verified))
	t.Logf("attempt=%d root_delta=%d ordinary_root_delta=%d sum_delta=%d count_delta=%d new_account_epoch=%d account_and_owner_audit_pairs=%d resource_journal_rows=%d rebase_history_rows=%d",
		attempt, after.root-before.root, after.ordinary-before.ordinary, after.sum-before.sum,
		after.count-before.count, accountEpoch, created, journalRows, sealed+published+verified)
	require.EqualValues(t, 1, created)
	require.EqualValues(t, 1, journalRows)
	require.Zero(t, sealed)
	require.Zero(t, published)
	require.Zero(t, verified)
	require.Equal(t, before.generation, after.generation)
	require.EqualValues(t, 1, after.count-before.count)
	require.Equal(t, before.root, after.root)
	require.Equal(t, before.ordinary, after.ordinary)
	require.Positive(t, accountEpoch)
	require.Equal(t, accountEpoch, after.sum-before.sum)
}

func projectAccountCreateRejections(t *testing.T, r protocolRig, binding domain.AccessBindingID, projects []string) (members, audits int) {
	t.Helper()
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.access_binding_target_members
		 WHERE binding_id=$1 AND object_type='iam.project' AND verification_status='REJECTED'
		  AND ($2::text[] IS NULL OR object_id=ANY($2))),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.access_binding.containment_rejected'
		  AND event_payload->>'binding_id'=$1 AND event_payload->>'object_type'='iam.project'
		  AND ($2::text[] IS NULL OR event_payload->>'object_id'=ANY($2)))`, binding, projects).Scan(&members, &audits))
	if projects != nil && (members != 0 || audits != 0) {
		// Cardinality alone could hide a duplicated audit for one project
		// and a missing audit for another.
		var distinctMembers, distinctAudits int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			(SELECT count(DISTINCT object_id) FROM ONLY kaname.access_binding_target_members
			 WHERE binding_id=$1 AND object_type='iam.project' AND verification_status='REJECTED'
			  AND object_id=ANY($2::text[])),
			(SELECT count(DISTINCT event_payload->>'object_id') FROM ONLY kaname.audit_outbox
			 WHERE event_type='iam.access_binding.containment_rejected' AND event_payload->>'binding_id'=$1
			  AND event_payload->>'object_type'='iam.project' AND event_payload->>'object_id'=ANY($2))`,
			binding, projects).Scan(&distinctMembers, &distinctAudits))
		require.Equal(t, members, distinctMembers)
		require.Equal(t, audits, distinctAudits)
	}
	return members, audits
}

func startProjectAccountCreateSweep(t *testing.T, r protocolRig, claim seed.BindingClaim, attempts int, full bool) *verificationSweep {
	t.Helper()
	pauses := slices.Repeat([]string{verificationEntry}, attempts)
	if !full {
		return startVerificationSweep(t, r, claim, false, pauses...)
	}
	trace := &verificationIntervalTrace{pauses: pauses, at: make(chan verificationStatement)}
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime, r.repo = pool, kanamepg.New(pool, nil)
	repo, contract := fullContractRepository(t, r)
	r.repo, r.ctx = repo, contract.Context(r.ctx)
	engine := bindingStageEngine(t, r, nil)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	sweep := &verificationSweep{verificationIntervalTrace: trace, ctx: ctx, done: make(chan struct{})}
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
