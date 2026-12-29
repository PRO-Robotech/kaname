// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const bindingProjectRoute213 = 20261229001342

// Runs the typed gRPC handler and operation reply interceptor in-process on
// the standard PostgreSQL fixture. The HTTP gateway and Kind are outside this test.
func TestBindingProjectAdmissionProtocol(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	t.Run("clean_seed", func(t *testing.T) {
		ctx, admin, _ := authorityTestDB(t)
		query, err := os.ReadFile("../../../../operator/test/kind/pg-binding-p12-clean.sql")
		require.NoError(t, err)
		check := func(want bool) {
			t.Helper()
			var clean bool
			bindingProjectAdmissionOK(t, "check initial identity census", admin.QueryRow(ctx, string(query)).Scan(&clean))
			require.Equal(t, want, clean, "only the system account owner may precede the public seed")
		}
		check(true)
		kac127SeedUserAndAccount(t, ctx, admin, "unexpected-identity")
		check(false)
	})
	runBindingProjectAdmission(t, 1, true)
}

// Collect a first sample and three repetitions for each profile on the same
// fixture. Each repetition creates a new binding and follows it through revoke.
func TestBindingProjectAdmissionRoute213Timing(t *testing.T) {
	runBindingProjectAdmission(t, 4, false)
}

func runBindingProjectAdmission(t *testing.T, samples int, checkRoleChange bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	for _, profile := range []struct {
		name, entry string
		contract    int
	}{
		{"Gen1", "authority_protocol_enter_full_v2", 1},
		{"FULL", "authority_protocol_enter_full_v3", 2},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fixture := newBindingProjectAdmission(t, profile.contract)
			before := fixture.primarySnapshot(t, profile.contract)
			defer func() {
				after := fixture.primarySnapshot(t, profile.contract)
				require.True(t, before == after, "AUTH row versions unchanged across the entire trial")
			}()
			for _, arm := range []struct {
				name, selector string
			}{
				{"ArmAnchor", "anchor"},
				{"ArmNames", "names"},
			} {
				t.Run(arm.name, func(t *testing.T) {
					for sample := range samples {
						t.Run(fmt.Sprintf("sample-%d", sample+1), func(t *testing.T) {
							fixture.exercise(t, arm.selector, profile.entry, sample == 0)
						})
					}
				})
			}
			if checkRoleChange {
				t.Run("RoleChangesAfterDiscovery", func(t *testing.T) {
					fixture.exerciseRoleChange(t, profile.entry)
				})
			}
		})
	}
}

// Use the same read-only observation and contract validation as the direct
// primary observer in Kind. Never copy the identity or row versions into logs.
func (f bindingProjectAdmission) primarySnapshot(t *testing.T, contract int) [4]string {
	t.Helper()
	query, err := os.ReadFile("../../../../operator/test/kind/pg-binding-p12-primary.sql")
	require.NoError(t, err)
	tx, err := f.rig.admin.BeginTx(f.rig.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	var observed struct {
		Server        int
		Writable      bool
		Mode          []int
		ContractValid bool `json:"contract_valid"`
		Versions      []string
		Model         []string
		Ledger        []int64
	}
	bindingProjectAdmissionOK(t, "observe primary profile", tx.QueryRow(f.rig.ctx, string(query)).Scan(&observed))
	bindingProjectAdmissionOK(t, "close primary observation", tx.Commit(f.rig.ctx))
	require.True(t, observed.Writable && observed.Server/10000 == 16 && observed.ContractValid)
	require.Equal(t, []int{contract, contract}, observed.Mode)
	require.Len(t, observed.Ledger, 213)
	require.EqualValues(t, bindingProjectRoute213, observed.Ledger[len(observed.Ledger)-1])
	id := f.rig.bundle.Identity()
	require.True(t, len(observed.Model) == 3 && observed.Model[0] == id.ModelID && observed.Model[1] == id.CatalogID && observed.Model[2] == id.ProjectorVersion)
	require.Len(t, observed.Versions, 4)
	for _, v := range observed.Versions {
		require.Regexp(t, `^[1-9][0-9]*/[0-9]+/\([0-9]+,[1-9][0-9]*\)$`, v)
	}
	return [4]string(observed.Versions)
}

type bindingProjectTimingSink struct {
	slog.Handler
	records chan []byte
}

func (s bindingProjectTimingSink) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (s bindingProjectTimingSink) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "binding admission timing" || r.Message == "binding create timing" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "timing" {
				data, _ := json.Marshal(a.Value.Any())
				select {
				case s.records <- data:
				default:
				}
			}
			return true
		})
	}
	return nil
}

func (f bindingProjectAdmission) verifyBackendTiming(t *testing.T, entry, binding, operation string) {
	t.Helper()
	var admitted, sample kaname.BindingTiming
	select {
	case record := <-f.records:
		bindingProjectAdmissionOK(t, "decode admission before dispatch", json.Unmarshal(record, &admitted))
		for _, id := range []string{f.rig.role, binding, operation, f.author, f.account, string(f.recipient), f.project} {
			require.False(t, strings.Contains(string(record), id), "raw identifiers do not belong in admission evidence")
		}
	default:
		t.Fatal("missing independent timing of the admitted command")
	}
	select {
	case record := <-f.records:
		bindingProjectAdmissionOK(t, "decode command timings", json.Unmarshal(record, &sample))
		for _, id := range []string{f.rig.role, binding, operation, f.author, f.account, string(f.recipient), f.project} {
			require.False(t, strings.Contains(string(record), id), "raw identifiers do not belong in timing evidence")
		}
	default:
		t.Fatal("the successful binding worker did not report its timing")
	}
	require.Empty(t, f.records)
	require.False(t, sample.Truncated)
	require.NotEmpty(t, admitted.Attempts)
	require.True(t, len(admitted.Attempts) < len(sample.Attempts))
	require.True(t, admitted.ClaimNS == 0 && admitted.WorkerNS == 0 && !admitted.Truncated &&
		admitted.AdmissionSendNS > 0 && admitted.AdmissionSendNS == sample.AdmissionSendNS &&
		admitted.AdmissionEndNS == sample.AdmissionEndNS && admitted.OperationSHA256 == sample.OperationSHA256 &&
		admitted.BindingSHA256 == sample.BindingSHA256, "the dispatch carries its own admission")
	for index, a := range admitted.Attempts {
		require.True(t, a != nil && a.CheckOnly && sample.Attempts[index] != nil && *a == *sample.Attempts[index],
			"worker has the exact frozen admission attempt")
	}
	require.True(t, admitted.Attempts[len(admitted.Attempts)-1].Rollback, "confirmed admission check rollback")
	require.True(t, sample.BindingSHA256 == kaname.BindingEvidenceDigest("binding", binding) &&
		sample.OperationSHA256 == kaname.BindingEvidenceDigest("operation", operation), "the worker reports this operation and binding")
	profile := f.rig.bundle.Identity()
	want := kaname.BindingIdentityDigest(profile.ModelID, profile.CatalogID, profile.ProjectorVersion)
	require.GreaterOrEqual(t, len(sample.Attempts), 2)
	var checked, committed bool
	var previous int64
	for i, a := range sample.Attempts {
		require.NotNil(t, a)
		require.False(t, committed || a.CheckOnly && checked)
		require.True(t, previous <= a.StartNS && a.StartNS <= a.EndNS)
		previous = a.EndNS
		if !a.Rollback && !a.Commit {
			continue
		}
		require.True(t, a.SameBackend, "one session for RR and RC")
		require.True(t, a.LoginVerified && a.LoginSHA256 == kaname.BindingEvidenceDigest("login", f.rig.role),
			"actual login for the signed decision")
		require.True(t, a.Authority && a.IdentitySHA256 == want && a.Entry == entry, "actual authority entry and identity")
		require.Equal(t, entry == "authority_protocol_enter_full_v3", a.PublicationVerified)
		if a.CheckOnly {
			require.True(t, a.Rollback && !a.Commit && !a.Effect && !a.Audit && !a.Outbox && a.EffectNS == 0)
			require.True(t, a.EndNS <= sample.AdmissionSendNS && sample.AdmissionSendNS <= sample.AdmissionEndNS &&
				sample.AdmissionEndNS <= sample.ClaimNS && sample.ClaimNS <= sample.WorkerNS, "admit then claim then dispatch")
			checked = true
		} else {
			require.True(t, checked && sample.WorkerNS <= a.StartNS && i == len(sample.Attempts)-1)
			require.True(t, a.Commit && !a.Rollback && a.Effect && a.Audit && a.Outbox,
				"confirmation, audit and original outbox belong to the same operation effect")
			require.True(t, a.AppliedNS <= a.EffectNS && a.EffectNS <= a.SendNS)
			committed = true
		}
		marks := []int64{a.StartNS, a.PoolReadyNS, a.RRStartNS, a.RRDoneNS, a.RCStartNS,
			a.AuthorityStartNS, a.AuthorityDoneNS, a.ProtectedNS, a.FinalizedNS, a.ApplyStartNS, a.AppliedNS, a.SendNS, a.EndNS}
		for j := 1; j < len(marks); j++ {
			require.LessOrEqual(t, marks[j-1], marks[j], "phase %d follows phase %d", j, j-1)
		}
	}
	require.True(t, checked && committed, "need separate admission rollback and effect commit")
}

type bindingProjectAdmission struct {
	bindingProjectAdmissionRuntime
	owner, reader    context.Context
	author           string
	account, project string
	recipient        domain.UserID
	roles            map[string]domain.RoleID
}

type bindingProjectAdmissionRuntime struct {
	records    chan []byte
	rig        protocolRig
	ops        *kanamepg.OperationRepo
	handler    *bindingapp.Handler
	updateRole *roleapp.UpdateRoleUseCase
	projects   *projectapp.GetProjectUseCase
	trace      *bindingProjectAdmissionTrace
}

func newBindingProjectAdmission(t *testing.T, contract int) bindingProjectAdmission {
	t.Helper()
	return newBindingProjectAdmissions(t, contract, 1, 1)[0]
}

func newBindingProjectAdmissions(t *testing.T, contract, accounts, pools int) []bindingProjectAdmission {
	t.Helper()
	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := world.r
	invitationDeliveryGrantReadiness(t, r)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	var server int
	var migration int64
	bindingProjectAdmissionOK(t, "read server and migration versions", r.runtime.QueryRow(r.ctx, `
		SELECT current_setting('server_version_num')::int / 10000,
		       (SELECT max(version_id) FROM public.goose_db_version WHERE is_applied)`).Scan(&server, &migration))
	require.Equal(t, 16, server)
	require.EqualValues(t, bindingProjectRoute213, migration)

	logger := slog.New(slog.DiscardHandler)
	store := personalBootstrapRegistrationStore(t, r, seat)
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
	setupOps := bindingOperationRepo(t, r)
	world.r, world.ctx, world.ops = r, r.ctx, setupOps
	registration := bindingLocalEpochFixture{sevenCRUDPublicWorld: world, store: store}
	source := rolePolicyCatalog(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	bindingProjectAdmissionOK(t, "wire role writer", err)
	door := authzcascade.WrapAdmitted(relverdict.NewAsker(r.runtime), personmarks.New(r.runtime))
	createRole := roleapp.NewCreateRoleUseCase(r.repo, setupOps, source).
		WithRoleAuthorityWriter(writers).WithRelationStore(door, logger)
	seed := func(suffix string) bindingProjectAdmission {
		t.Helper()
		r, registration := r, registration
		if accounts > 1 {
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			registration.r, registration.ctx = r, r.ctx
		}
		owner := registerProjectInviteUser(t, r, registrar, "project-admission-owner"+suffix+"@example.invalid")
		confirmProjectInviteUser(t, registration, owner)
		readerEmail := "project-admission-reader" + suffix + "@example.invalid"
		reader := registerProjectInviteUser(t, r, registrar, readerEmail)
		confirmProjectInviteUser(t, registration, reader)
		account := owner.View.User.AccountID
		ownerCtx := bindingProjectAdmissionCaller(t, r, owner.View.User, account)

		var project string
		bindingProjectAdmissionOK(t, "find canonical owner's registered project", r.runtime.QueryRow(r.ctx, `
		SELECT p.id FROM ONLY kaname.projects p JOIN ONLY kaname.accounts a ON a.id=p.account_id
			WHERE a.id=$1 AND a.owner_user_id=$2 AND p.name='default'`, account, owner.View.User.ID).Scan(&project))
		invite := newProjectInviteUseCase(t, registration.sevenCRUDPublicWorld)
		membership, err := invite.CreateMembership(ownerCtx, membershipapp.CreateInput{
			AccountID: account, Email: domain.Email(readerEmail),
		})
		bindingProjectAdmissionOK(t, "admit active membership", err)
		bindingProjectAdmissionWait(t, r.ctx, setupOps, membership.ID)
		var member bool
		bindingProjectAdmissionOK(t, "check active membership", r.runtime.QueryRow(r.ctx, `
		SELECT EXISTS (
				SELECT FROM ONLY kaname.memberships m JOIN ONLY kaname.users u ON u.id=m.user_id
				WHERE m.account_id=$1 AND m.user_id=$2 AND m.state='ACTIVE' AND u.invite_status='ACTIVE'
			)`, account, reader.View.User.ID).Scan(&member))
		require.True(t, member, "recipient is an active member")
		require.True(t, owner.View.User.ID != reader.View.User.ID, "recipient differs from owner")
		readerCtx := bindingProjectAdmissionCaller(t, r, reader.View.User, account)

		roles := make(map[string]domain.RoleID, 2)
		for _, arm := range []string{"anchor", "names"} {
			rule := domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}
			if arm == "names" {
				rule.ResourceNames = []string{project}
			}
			role := domain.Role{AccountID: account, Name: domain.RoleName("probe_" + arm + "_admission"), Rules: domain.Rules{rule}}
			op, err := createRole.Execute(ownerCtx, role)
			bindingProjectAdmissionOK(t, "admit project-read role", err)
			bindingProjectAdmissionWait(t, r.ctx, setupOps, op.ID)
			var roleID domain.RoleID
			bindingProjectAdmissionOK(t, "check exact live selector", r.runtime.QueryRow(r.ctx, `
				SELECT r.id FROM ONLY kaname.roles r
				WHERE r.account_id=$1 AND r.name=$2 AND NOT r.is_system AND
				  (SELECT count(*) FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=r.id)=1 AND EXISTS (
				      SELECT FROM ONLY kaname.role_rule_selectors s
				      JOIN ONLY kaname.role_verb v ON v.role_id=s.role_id AND v.live
				      WHERE v.object_type='iam.project' AND v.verb='get' AND s.live AND s.role_id=r.id AND s.arm=$3 AND s.object_types=ARRAY['iam.project']::text[]
				        AND coalesce(s.resource_names,ARRAY[]::text[])=coalesce($4::text[],ARRAY[]::text[])
				  )`, account, role.Name, arm, rule.ResourceNames).Scan(&roleID))
			roles[arm] = roleID
			bindingProjectAdmissionPreflight(t, r, arm, rule, string(owner.View.User.ID),
				string(reader.View.User.ID), string(account), project, string(roleID))
		}
		return bindingProjectAdmission{
			owner: ownerCtx, reader: readerCtx, account: string(account), project: project,
			author: string(owner.View.User.ID), recipient: reader.View.User.ID, roles: roles,
		}
	}
	fixtures := make([]bindingProjectAdmission, accounts)
	for i := range fixtures {
		suffix := ""
		if i > 0 {
			suffix = fmt.Sprintf("-%d", i)
		}
		fixtures[i] = seed(suffix)
	}
	if accounts > 1 {
		r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	}
	if contract == 2 {
		bindingProjectAdmissionOK(t, "close Gen1 bundle", lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
		fullContractActivate(t, r)
	}
	id := r.bundle.Identity()
	var ready bool
	bindingProjectAdmissionOK(t, "read strict authority contract", r.admin.QueryRow(r.ctx, `
		SELECT s.phase='active' AND p.enforcement='strict'
		   AND (c.required_contract,c.staged_contract)=($1::int,$1::int)
		   AND (s.model_id,s.catalog_id,s.projector_version)=($2,$3,$4)
		FROM kaname.authority_semantic_identity s
		CROSS JOIN kaname.authority_writer_protocol p CROSS JOIN kaname.authority_writer_contract c
		WHERE s.singleton AND p.singleton AND c.singleton`, contract, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&ready))
	require.True(t, ready, "strict protocol and bundle match the selected contract")

	for replica := range pools {
		r := r
		trace := &bindingProjectAdmissionTrace{account: fixtures[replica].account, project: fixtures[replica].project}
		cfg := r.runtime.Config()
		cfg.ConnConfig.Tracer = trace
		if accounts > 1 {
			cfg.ConnConfig.Tracer = bindingProjectWithdrawalTracer{trace}
		}
		cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			var login bool
			if err := conn.QueryRow(ctx, "SELECT current_user::text=$1 AND session_user::text=$1", r.role).Scan(&login); err != nil {
				return err
			}
			if !login {
				return fmt.Errorf("unexpected writer login")
			}
			return nil
		}
		pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
		bindingProjectAdmissionOK(t, "open traced runtime pool", err)
		t.Cleanup(pool.Close)
		r.runtime, r.repo = pool, kanamepg.New(pool, nil)
		if contract == 2 {
			r.repo, _ = fullContractRepository(t, r)
		} else {
			bindingProjectAdmissionOK(t, "validate Gen1 runtime contract", r.repo.ValidateStagedWriterContract(r.ctx))
		}
		ops := bindingOperationRepo(t, r)
		writers, err = kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
		bindingProjectAdmissionOK(t, "wire binding authority", err)
		group, err := kanamepg.NewGroupMembershipParticipant(r.ctx, r.repo, r.bundle)
		bindingProjectAdmissionOK(t, "wire group participant", err)
		stages, err := group.NewBindingStageParticipant(r.ctx, logger)
		bindingProjectAdmissionOK(t, "wire staged binding participant", err)
		resource, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
		bindingProjectAdmissionOK(t, "wire resource participant", err)
		objects, err := resource.NewObjectReconciler(logger)
		bindingProjectAdmissionOK(t, "wire object reconciler", err)
		engine := reconcile.New(kanamepg.NewReconcileAdapter(pool, source), logger, source)
		bindingProjectAdmissionOK(t, "install staged binding reconciler", engine.WithStagedBindingReconciler(stages))
		bindingProjectAdmissionOK(t, "install staged object reconciler", engine.WithObjectReconciler(objects))

		sink := bindingProjectTimingSink{slog.DiscardHandler, make(chan []byte, 4)}
		create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, source).
			WithBindingDecisions(bindingProjectAdmissionDecisions{writers}).
			WithRegisteredKeys(kanamepg.NewRegisteredKeys(pool)).WithRelationStore(door, slog.New(sink)).
			WithReconciler(bindingProjectAdmissionForward{engine})
		revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).
			WithRelationStore(door, logger).WithBindingWithdrawal(stages)
		plans, err := authzmodel.New(r.bundle.ModelSource())
		bindingProjectAdmissionOK(t, "load project read model", err)
		primary := kanamepg.NewPrimaryAccountDecisions(pool, plans)
		getBinding := bindingapp.NewGetAccessBindingUseCase(primary.PublicViews(r.repo)).
			WithRelationStore(door, logger).WithRelationQueries(door)
		handler := bindingapp.NewHandler(create, nil, getBinding, nil, nil, nil, nil).WithRevoke(revoke)
		handler.EnableBindingTiming()
		updateRole := roleapp.NewUpdateRoleUseCase(r.repo, ops, source).
			WithRoleAuthorityWriter(writers).WithRoleUpdateAuthorityAdmission(writers).
			WithTupleReconciler(bindingapp.NewRoleTupleReconciler())
		runtime := bindingProjectAdmissionRuntime{
			rig: r, trace: trace, records: sink.records, ops: ops, handler: handler,
			updateRole: updateRole,
			projects:   projectapp.NewGetProjectUseCase(primary.PublicViews(r.repo)).WithRelationStore(primary),
		}
		for i := replica; i < len(fixtures); i += pools {
			fixtures[i].bindingProjectAdmissionRuntime = runtime
		}
	}
	return fixtures
}

func bindingProjectAdmissionCaller(t *testing.T, r protocolRig, user domain.User, account domain.AccountID) context.Context {
	t.Helper()
	w, err := kanamepg.NewHumanSessionRepo(r.admin).Writer(r.ctx)
	bindingProjectAdmissionOK(t, "open session fixture writer", err)
	defer func() { _ = w.Rollback(r.ctx) }()
	session, _, err := humansession.IssueSession(r.ctx, w, humansession.IssueInput{
		User: user, Presented: []assurance.Presentation{assurance.PasswordPresented()},
		At: time.Now().UTC(), TTL: time.Hour, OperationAccountID: account,
	})
	bindingProjectAdmissionOK(t, "issue human session", err)
	bindingProjectAdmissionOK(t, "commit human session", w.Commit(r.ctx))
	md := metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(user.ID),
		edgecredential.MetaSessionID, string(session.ID))
	incoming := metadata.NewIncomingContext(r.ctx, md)
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_Create_FullMethodName}
	var caller context.Context
	handle := grpc.UnaryHandler(func(ctx context.Context, _ any) (any, error) {
		caller = ctx
		return nil, nil
	})
	chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
	for i := len(chain) - 1; i >= 0; i-- {
		interceptor, next := chain[i], handle
		handle = func(ctx context.Context, req any) (any, error) { return interceptor(ctx, req, info, next) }
	}
	_, err = handle(incoming, nil)
	bindingProjectAdmissionOK(t, "extract public principal at the gRPC boundary", err)
	require.NotNil(t, caller)
	login, verified, err := authzguard.ResolveOperationLogin(caller, kanamepg.NewHumanSessionRepo(r.runtime))
	bindingProjectAdmissionOK(t, "resolve human session", err)
	require.True(t, verified && login.Session == session.ID, "real session for the synthetic caller")
	return context.WithoutCancel(caller)
}

// Exercise the same cohort census used by the Kind runner. The in-process
// fixture does not run delivery workers. Its pending events must remain visible.
func (f bindingProjectAdmission) checkCreationCensus(t *testing.T, arm, binding, operation string) {
	t.Helper()
	query, err := os.ReadFile("../../../../operator/test/kind/pg-binding-p12-debt.sql")
	require.NoError(t, err)
	stmt := strings.Replace(string(query), "/* P12_PAIRS */",
		"(0, $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::text)", 1)
	tx, err := f.rig.admin.BeginTx(f.rig.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	var summary struct {
		Primary bool
		Extra   int `json:"unaccounted_operations"`
		Rows    []struct {
			Bindings     int
			Operations   int
			Confirmed    bool   `json:"confirmed_binding"`
			Outcome      string `json:"operation_outcome"`
			Contribution bool   `json:"own_contribution"`
			Reconciles   int    `json:"reconcile_rows"`
			Audit        int    `json:"audit_rows"`
			Ack          int    `json:"audit_ack"`
		}
	}
	var bindingID, operationID *string
	if binding != "" {
		bindingID, operationID = &binding, &operation
	}
	err = tx.QueryRow(f.rig.ctx, stmt, f.account, f.author, f.recipient, f.roles[arm], f.project,
		bindingID, operationID).Scan(&summary)
	require.NoError(t, err)
	require.Len(t, summary.Rows, 1)
	row := summary.Rows[0]
	if bindingID == nil {
		require.True(t, summary.Primary && summary.Extra == 0 && row.Bindings == 0 && row.Operations == 0 &&
			!row.Confirmed && !row.Contribution && row.Reconciles == 0 && row.Audit == 0,
			"empty project grant cohort before admission, census %+v", summary)
		require.NoError(t, tx.Commit(f.rig.ctx))
		return
	}
	// A minimal public LRO is still resolvable by its admission. A different
	// principal or account cannot supply the candidate for that same slot.
	target, err := os.ReadFile("../../../../operator/test/kind/pg-binding-p12-target.sql")
	require.NoError(t, err)
	lookup := strings.Replace(string(target), "/* P12_LOOKUPS */",
		"(0, $1::text, $2::text, $3::text), (1, $1::text, $2::text, $4::text), (2, $1::text, NULL::text, $3::text)", 1)
	var targets [][]any
	err = tx.QueryRow(f.rig.ctx, lookup, operation, f.account, f.author, f.recipient).Scan(&targets)
	bindingProjectAdmissionOK(t, "read proposed target of the exact public receipt", err)
	require.True(t, len(targets) == 3 && len(targets[0]) == 2 && targets[0][1] == binding &&
		len(targets[1]) == 2 && targets[1][1] == nil && len(targets[2]) == 2 && targets[2][1] == nil,
		"one proposed target for the admitted account and creator")
	require.True(t, summary.Primary && summary.Extra == 0 && row.Bindings == 1 && row.Operations == 1 &&
		row.Confirmed && row.Outcome == "applied" && row.Contribution && row.Reconciles == 1 && row.Audit == 1 &&
		row.Ack == 0, "expected exact effect with audit still pending, census %+v", summary)
	require.NoError(t, tx.Commit(f.rig.ctx))
}

func (f bindingProjectAdmission) projectGrantRequest(arm string) *iamv1.CreateAccessBindingRequest {
	return &iamv1.CreateAccessBindingRequest{
		ScopeType: "iam.account", ScopeId: f.account, RoleId: string(f.roles[arm]),
		Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: string(f.recipient)}},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{
			Resources: []*iamv1.ResourceRef{{Type: "iam.project", Id: f.project}},
		}}},
	}
}

func (f bindingProjectAdmission) exerciseRoleChange(t *testing.T, entry string) {
	t.Helper()
	owner, cancelOwner := context.WithTimeout(f.owner, 30*time.Second)
	defer cancelOwner()
	reader, cancelReader := context.WithTimeout(f.reader, 30*time.Second)
	defer cancelReader()
	project := domain.ProjectID(f.project)
	_, err := f.projects.Execute(reader, project)
	require.Equal(t, codes.NotFound, status.Code(err), "reader denied before grant")

	forward := &bindingProjectAdmissionForwardResult{finished: make(chan struct{})}
	owner = context.WithValue(owner, bindingProjectAdmissionForwardKey{}, forward)
	trace := newBindingProjectAdmissionSample()
	trace.beforeCheckRC = func() {
		// The first RR has committed, and pgx has yet to send BEGIN RC.
		// Commit the role update on another connection before releasing it.
		op, err := f.updateRole.Execute(owner, roleapp.UpdateRoleInput{
			ID: f.roles["anchor"], UpdateMask: []string{"rules"},
			Rules: domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"update"}}},
		})
		bindingProjectAdmissionOK(t, "admit role change", err)
		bindingProjectAdmissionWait(t, owner, f.ops, op.ID)
	}
	f.trace.active.Store(trace)
	defer f.trace.active.Store(nil)

	op, err := f.handler.Create(owner, f.projectGrantRequest("anchor"))
	bindingProjectAdmissionOK(t, "admit binding with changed role", err)
	var proposed iamv1.CreateAccessBindingMetadata
	require.NoError(t, op.GetMetadata().UnmarshalTo(&proposed))
	id := proposed.GetAccessBindingId()
	require.NotEmpty(t, id)
	t.Cleanup(func() { f.cleanupGrant(t, id) })
	bindingProjectAdmissionWait(t, owner, f.ops, op.GetId())
	stored, err := f.ops.Get(owner, op.GetId())
	bindingProjectAdmissionOK(t, "read effect for binding with changed role", err)
	requireBindingOperationApplied(t, f.rig, stored, id)
	select {
	case <-forward.finished:
		bindingProjectAdmissionOK(t, "reconcile binding with changed role", forward.grantErr)
		bindingProjectAdmissionOK(t, "reconcile binding object", forward.objectErr)
		require.Equal(t, id, forward.id)
	case <-owner.Done():
		t.Fatal("reconciliation of binding with changed role did not finish")
	}

	var contribution []string
	bindingProjectAdmissionOK(t, "read the changed role's project contribution", f.rig.runtime.QueryRow(owner, `
		SELECT ARRAY(SELECT relation FROM ONLY kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND source='member' AND fga_user=$2 AND object=$3 ORDER BY relation)`,
		id, "user:"+string(f.recipient), "project:"+f.project).Scan(&contribution))
	// An update rule also materializes the editor tier. Project.Get uses v_get.
	require.Equal(t, []string{"editor", "v_update"}, contribution, "binding materializes the new rule")
	_, err = f.projects.Execute(reader, project)
	require.Equal(t, codes.NotFound, status.Code(err), "binding does not grant the previous Project.Get")
	trace.checkRoleChangeRetry(t, entry)
}

func (f bindingProjectAdmission) exercise(t *testing.T, arm, entry string, first bool) {
	t.Helper()
	owner, cancelOwner := context.WithTimeout(f.owner, 30*time.Second)
	defer cancelOwner()
	reader, cancelReader := context.WithTimeout(f.reader, 30*time.Second)
	defer cancelReader()
	project := domain.ProjectID(f.project)
	_, err := f.projects.Execute(reader, project)
	require.Equal(t, codes.NotFound, status.Code(err), "reader denied before grant")
	_, err = f.projects.Execute(owner, project)
	bindingProjectAdmissionOK(t, "owner initially reads project", err)
	if first {
		f.checkCreationCensus(t, arm, "", "")
	}

	req := f.projectGrantRequest(arm)
	forward := &bindingProjectAdmissionForwardResult{finished: make(chan struct{})}
	owner = context.WithValue(owner, bindingProjectAdmissionForwardKey{}, forward)
	trace := newBindingProjectAdmissionSample()
	f.trace.active.Store(trace)
	defer f.trace.active.Store(nil)
	readerOfOps := f.ops.PublicReads()
	reply := shared.OperationReplyUnary(readerOfOps)
	start := time.Now()
	var proposed iamv1.CreateAccessBindingMetadata
	value, err := reply(owner, req, &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_Create_FullMethodName},
		func(ctx context.Context, _ any) (any, error) {
			accepted, err := f.handler.Create(ctx, req)
			if err != nil {
				return nil, err
			}
			return accepted, accepted.GetMetadata().UnmarshalTo(&proposed)
		})
	accepted := time.Now()
	cleanup := proposed.GetAccessBindingId()
	t.Cleanup(func() {
		if cleanup != "" {
			f.cleanupGrant(t, cleanup)
		}
	})
	bindingProjectAdmissionOK(t, "public Create RPC handler", err)
	require.NotEmpty(t, proposed.GetAccessBindingId())
	op := value.(*operationpb.Operation)
	require.False(t, op.GetDone())
	require.NotEmpty(t, op.GetId())
	projectRead := make(chan bindingProjectAdmissionVisibility, 1)
	go func() { projectRead <- f.observeProject(reader, start) }()
	bindingProjectAdmissionOK(t, "wait for dispatched creation", operations.Wait(owner))
	done, err := shared.PublicOperationHandler(readerOfOps).Get(owner, &operationpb.GetOperationRequest{OperationId: op.GetId()})
	bindingProjectAdmissionOK(t, "public Operation.Get", err)
	terminalSeen := time.Now()
	require.True(t, done.GetDone() && done.GetError() == nil, "public creation receipt succeeded")
	// PublicReads has no resource Get port. The owner gets the minimal success
	// receipt, while the completed executor row keeps its typed result.
	require.True(t, done.GetResponse().MessageIs(&emptypb.Empty{}), "public receipt carries the minimal success result")
	stored, err := f.ops.Get(owner, op.GetId())
	bindingProjectAdmissionOK(t, "read the executor result", err)
	require.True(t, stored.Done && stored.Error == nil, "stored creation operation succeeded")
	var created iamv1.AccessBinding
	bindingProjectAdmissionOK(t, "decode the stored binding result", stored.Response.UnmarshalTo(&created))
	require.True(t, created.GetId() == proposed.GetAccessBindingId(), "executor result matches the admitted binding")

	passes := forward
	select {
	case <-passes.finished:
		bindingProjectAdmissionOK(t, "first staged binding reconciliation", passes.grantErr)
		bindingProjectAdmissionOK(t, "binding object reconciliation", passes.objectErr)
	case <-owner.Done():
		t.Fatal("detached reconciliation did not finish")
	}
	f.trace.active.Store(nil)
	require.True(t, passes.id == created.GetId(), "reconciliation belongs to the created binding")
	f.verifyBackendTiming(t, entry, created.GetId(), op.GetId())
	visibility := <-projectRead
	bindingProjectAdmissionOK(t, "reader has Project.Get after grant", visibility.err)
	require.True(t, visibility.project == project, "returned project matches the grant")

	var applied, contribution bool
	bindingProjectAdmissionOK(t, "read confirmed operation and exact contribution", f.rig.runtime.QueryRow(owner, `
		SELECT EXISTS (
			SELECT FROM ONLY kaname.operation_admissions a JOIN ONLY kaname.operations o ON o.id=a.operation_id
			WHERE a.operation_id=$1 AND a.proposed AND a.target_id=$2 AND a.target_generation IS NOT NULL
			  AND o.execution_token IS NOT NULL AND o.execution_effect='applied' AND o.done
		), EXISTS (
			SELECT FROM ONLY kaname.access_bindings b
			JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
			JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id=b.id
			JOIN ONLY kaname.access_binding_target_members m ON m.binding_id=b.id
			WHERE b.id=$2 AND b.status='ACTIVE' AND b.resource_type='account' AND b.resource_id=$6
			  AND b.subject_type='user' AND s.subject_type='user' AND b.subject_id=$7 AND s.subject_id=$7
			  AND e.source='member' AND e.member_object_type='iam.project' AND e.member_object_id=$5
			  AND e.fga_user=$3 AND e.relation='v_get' AND e.object=$4
			  AND m.object_type='iam.project' AND m.object_id=$5 AND m.verification_status='ACTIVE'
		)`, op.GetId(), created.GetId(), "user:"+string(f.recipient), "project:"+f.project, f.project,
		f.account, f.recipient).Scan(&applied, &contribution))
	require.True(t, applied, "successful receipt has a durable admission, claim and effect")
	require.True(t, contribution, "first reconciliation durably grants exactly the tested project verb")
	projectView, err := f.projects.Execute(reader, project)
	bindingProjectAdmissionOK(t, "read project after the contribution is durable", err)
	require.True(t, projectView.ID == project, "project access survives the first reconciliation")
	trace.check(t, entry, created.GetId(), start, accepted, terminalSeen, passes.grantDone, visibility)
	if first {
		f.checkCreationCensus(t, arm, created.GetId(), op.GetId())
	}

	get := &iamv1.GetAccessBindingRequest{AccessBindingId: created.GetId()}
	active, err := f.handler.Get(owner, get)
	bindingProjectAdmissionOK(t, "read active binding as its owner", err)
	require.True(t, active.GetId() == created.GetId() && active.GetStatus() == iamv1.AccessBinding_ACTIVE &&
		active.GetGrantedByUserId() == f.author, "owner read confirms the active binding before revoke")
	revoke, err := f.handler.Revoke(owner, &iamv1.RevokeAccessBindingRequest{AccessBindingId: created.GetId()})
	bindingProjectAdmissionOK(t, "public Revoke RPC handler", err)
	bindingProjectAdmissionWait(t, owner, f.ops, revoke.GetId())
	cleanup = ""
	f.checkRevokedProjectGrant(t, arm, created.GetId(), revoke.GetId(), owner, reader)
}

func (f bindingProjectAdmission) checkRevokedProjectGrant(t *testing.T, arm, binding, operation string, owner, reader context.Context) {
	t.Helper()
	// Exercise the same public receipt and resource read as mixed-version
	// Kind. A minimal owner receipt confirms the operation only.
	receipt, err := shared.PublicOperationHandler(f.ops.PublicReads()).Get(owner, &operationpb.GetOperationRequest{OperationId: operation})
	bindingProjectAdmissionOK(t, "read completed public revocation", err)
	require.True(t, receipt.GetId() == operation && receipt.GetDone() && receipt.GetError() == nil &&
		receipt.GetResponse().MessageIs(&emptypb.Empty{}), "minimal public receipt of the completed revocation")
	current, err := f.handler.Get(owner, &iamv1.GetAccessBindingRequest{AccessBindingId: binding})
	bindingProjectAdmissionOK(t, "read revoked binding as its owner", err)
	require.True(t, current.GetId() == binding && current.GetStatus() == iamv1.AccessBinding_REVOKED &&
		current.GetGrantedByUserId() == f.author && current.GetRevokedByUserId() == f.author &&
		current.GetRevokedAt() != nil && current.GetRevocationReason() == iamv1.AccessBinding_REVOCATION_REASON_REVOKE,
		"owner read confirms the original grant and its explicit revocation")
	var revoked, historicalContribution bool
	bindingProjectAdmissionOK(t, "read durable revocation", f.rig.runtime.QueryRow(owner, `
		SELECT EXISTS (
			SELECT FROM ONLY kaname.access_bindings b WHERE b.id=$1 AND b.status='REVOKED' AND b.revoked_at IS NOT NULL
		) AND EXISTS (
			SELECT FROM ONLY kaname.operations o WHERE o.id=$2 AND o.done AND o.execution_effect='applied'
		), EXISTS (
			SELECT FROM ONLY kaname.access_binding_emitted_tuples e
			WHERE e.binding_id=$1 AND e.fga_user=$3 AND e.relation='v_get' AND e.object=$4
		)`, binding, operation, "user:"+string(f.recipient), "project:"+f.project).
		Scan(&revoked, &historicalContribution))
	require.True(t, revoked, "revocation effect is durable")
	require.True(t, historicalContribution, "soft revoke preserves the historical ledger contribution")
	windowSQL, err := os.ReadFile("../../../../operator/test/kind/binding-direct.sql")
	require.NoError(t, err)
	observation := strings.NewReplacer("$binding", binding, "$owner", f.author, "$reader", string(f.recipient),
		"$account", f.account, "$role", string(f.roles[arm]), "$project", f.project).Replace(string(windowSQL))
	var history struct {
		Status              string
		Subjects, Withdrawn bool
		Matched, Total      int
		DirectFact          *bool `json:"direct_fact"`
	}
	bindingProjectAdmissionOK(t, "read S12g withdrawal evidence", f.rig.runtime.QueryRow(owner, observation).Scan(&history))
	require.Equal(t, "REVOKED", history.Status)
	require.True(t, history.Subjects && history.Withdrawn)
	require.Equal(t, 1, history.Matched)
	require.GreaterOrEqual(t, history.Total, history.Matched)
	require.NotNil(t, history.DirectFact)
	require.False(t, *history.DirectFact)
	project := domain.ProjectID(f.project)
	_, err = f.projects.Execute(reader, project)
	require.Equal(t, codes.NotFound, status.Code(err), "reader denied after revoke")
	_, err = f.projects.Execute(owner, project)
	bindingProjectAdmissionOK(t, "owner retains Project.Get after revoke", err)
}

// Run the Kind observer against a real projection, even in the in-process test.
func bindingProjectAdmissionPreflight(t *testing.T, r protocolRig, arm string, rule domain.Rule, owner, reader, account, project, role string) {
	t.Helper()
	query, err := os.ReadFile("../../../../operator/test/kind/pg-binding-p12-preflight.sql")
	require.NoError(t, err)
	stmt := strings.NewReplacer("/* fixture */", "($1::text, $2::text, $3::text, $4::text, $5::text, $6::text)",
		"'/* arm */'", "$7::text").Replace(string(query))
	for _, test := range []struct {
		fingerprint string
		matches     int
	}{{rule.Fingerprint(), 1}, {strings.Repeat("0", 64), 0}} {
		var summary struct {
			Primary, Catalog                                                      bool
			Pairs, Account, People, Membership, Project, Role, Projection, Unused int
		}
		err := r.admin.QueryRow(r.ctx, stmt, owner, reader, account, project, role, test.fingerprint, arm).Scan(&summary)
		require.NoError(t, err)
		require.True(t, summary.Primary && summary.Catalog && summary.Pairs == 1 && summary.Account == 1 &&
			summary.People == 1 && summary.Membership == 1 && summary.Project == 1 && summary.Role == 1 &&
			summary.Projection == test.matches && summary.Unused == 1, "source witness %+v", summary)
	}
}

// A failed assertion after Create must not leave the next sample with a prior grant.
func (f bindingProjectAdmission) cleanupGrant(t *testing.T, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.owner, 30*time.Second)
	defer cancel()
	bindingProjectAdmissionOK(t, "wait for creation before cleanup", operations.Wait(ctx))
	var active bool
	bindingProjectAdmissionOK(t, "check whether cleanup is needed", f.rig.runtime.QueryRow(ctx, `
		SELECT EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=$1 AND status='ACTIVE')`, id).Scan(&active))
	if active {
		revoke, err := f.handler.Revoke(ctx, &iamv1.RevokeAccessBindingRequest{AccessBindingId: id})
		bindingProjectAdmissionOK(t, "revoke remaining synthetic grant", err)
		bindingProjectAdmissionWait(t, ctx, f.ops, revoke.GetId())
	}
}

type bindingProjectAdmissionVisibility struct {
	lower, upper time.Time
	project      domain.ProjectID
	err          error
}

func (f bindingProjectAdmission) observeProject(ctx context.Context, start time.Time) bindingProjectAdmissionVisibility {
	interval := time.NewTicker(5 * time.Millisecond)
	defer interval.Stop()
	lower := start
	for {
		attempt := time.Now()
		project, err := f.projects.Execute(ctx, domain.ProjectID(f.project))
		if status.Code(err) != codes.NotFound {
			return bindingProjectAdmissionVisibility{lower, time.Now(), project.ID, err}
		}
		lower = attempt
		select {
		case <-ctx.Done():
			return bindingProjectAdmissionVisibility{err: ctx.Err()}
		case <-interval.C:
		}
	}
}

func bindingProjectAdmissionWait(t *testing.T, ctx context.Context, ops operations.Repo, id string) {
	t.Helper()
	bindingProjectAdmissionOK(t, "wait for dispatched operation", operations.Wait(ctx))
	op, err := ops.Get(ctx, id)
	bindingProjectAdmissionOK(t, "read completed operation", err)
	require.True(t, op.Done && op.Error == nil, "operation completed successfully")
}

func bindingProjectAdmissionOK(t *testing.T, step string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s failed (grpc=%s, error type=%T)", step, status.Code(err), err)
	}
}
