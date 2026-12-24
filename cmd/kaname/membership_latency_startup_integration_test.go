// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/signingkeygen"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type membershipLatencyTarget struct {
	user, membership string
}

type membershipLatencyNode struct {
	membership iamv1.MembershipServiceClient
	projects   iamv1.ProjectServiceClient
	operations operationpb.OperationServiceClient
}

type membershipLatencyPools struct {
	Runtime int32 `json:"runtime_max_conns"`
	Writer  int32 `json:"writer_max_conns"`
}

type membershipLatencyWorld struct {
	pools                                      []membershipLatencyPools
	owner                                      *pgxpool.Pool
	nodes                                      [2]membershipLatencyNode
	targets                                    []membershipLatencyTarget
	account, projectA, projectB, actor, client string
	logger                                     *slog.Logger
	verification                               chainKeys
	mint                                       func(string, string, string, time.Time) string
	postgresVersion                            string
	enrollment                                 kanamepg.WriterEnrollment
}

type membershipLatencyStartupObserver struct {
	runtimePool func(*testing.T, context.Context, *pgxpool.Pool) *pgxpool.Pool
	rpc         grpc.UnaryServerInterceptor
}

const membershipLatencyRedirect = "https://membership-latency.example.test/callback"

// The measured RPCs go through the public listener, the real handlers and
// the same writer and primary snapshot providers as service startup. Each
// listener has its own startup state, caches and two database pools.
func newMembershipLatencyWorld(t *testing.T, ctx context.Context, owner *pgxpool.Pool, logger *slog.Logger,
	settings membershipLatencySettings, observers ...membershipLatencyStartupObserver,
) *membershipLatencyWorld {
	t.Helper()
	var observer membershipLatencyStartupObserver
	if len(observers) != 0 {
		require.Len(t, observers, 1)
		observer = observers[0]
	}
	world := &membershipLatencyWorld{owner: owner, logger: logger}
	var primary bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT NOT pg_is_in_recovery(),current_setting('server_version')`).
		Scan(&primary, &world.postgresVersion))
	require.True(t, primary, "commit interval must be observed on the primary")
	world.verification, world.mint = membershipLatencySigning(t)
	ownerA, accountA := fullStartupSeedPersonIn(t, ctx, owner, "latency account A", "member-latency-a")
	ownerB, accountB := fullStartupSeedPersonIn(t, ctx, owner, "latency account B", "member-latency-b")
	actor, _ := fullStartupSeedPerson(t, ctx, owner, "latency operator")
	world.account, world.actor = accountA, actor
	world.client = ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	world.projectA, world.projectB = ids.NewID(domain.PrefixProject), ids.NewID(domain.PrefixProject)
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		const sql = `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'latency-a'),($3,$4,'latency-b')`
		if _, err := tx.Exec(ctx, sql, world.projectA, accountA, world.projectB, accountB); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kaname.interactive_clients(id,name,redirect_uris,client_id,token_endpoint_auth_method)
 VALUES($1,'membership-latency',ARRAY[$2::text],$1,'none')`, world.client, membershipLatencyRedirect); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state)
 VALUES($1,'totp','membership-latency-synthetic-factor','active')`, actor); err != nil {
			return err
		}
		if _, err := membershipLatencyMember(ctx, tx, actor, accountA, ownerA); err != nil {
			return err
		}
		_, created, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
		if err != nil {
			return err
		}
		require.True(t, created)
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
			{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
			{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + accountA},
			{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + accountB},
			{User: "account:" + accountA, Relation: "account", Object: "project:" + world.projectA},
			{User: "account:" + accountB, Relation: "account", Object: "project:" + world.projectB},
		})
	}))
	world.seedTargets(t, ctx, settings.samples, accountB, ownerA, ownerB)

	model, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	enrollment := kanamepg.WriterEnrollment{Bundle: bundle, Full: settings.authority == "published-full"}
	if enrollment.Full {
		publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
		enrollment.Bundle, enrollment.Revision, enrollment.Digest = publication.Bundle, publication.Revision, publication.Digest
	} else {
		require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	}
	firstRuntime := fullStartupRuntimePool(t, ctx, owner)
	// Keep the normal server budget check. Only the two application pools
	// share this setting. The fixture and observer retain their own pool.
	if settings.runtimeMaxConns > 0 {
		cfg := firstRuntime.Config()
		cfg.MaxConns = int32(settings.runtimeMaxConns)
		cfg.MinConns = min(cfg.MinConns, cfg.MaxConns)
		cfg.MinIdleConns = min(cfg.MinIdleConns, cfg.MaxConns)
		firstRuntime.Close()
		capped, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(capped.Close)
		firstRuntime = capped
	}
	if observer.runtimePool != nil {
		firstRuntime = observer.runtimePool(t, ctx, firstRuntime)
	}
	secondRuntime, err := pgxpool.NewWithConfig(ctx, firstRuntime.Config())
	require.NoError(t, err)
	t.Cleanup(secondRuntime.Close)
	seatName, password := fullStartupRestrictedLogin(t, ctx, owner)
	enrollment.RuntimeRole, enrollment.ExecutorRole = firstRuntime.Config().ConnConfig.User, seatName
	world.enrollment = enrollment
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, enrollment.RuntimeRole, seatName)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_MEMBERSHIP_LATENCY_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = len(world.nodes)
	// The two replicas share the connection limit of one temporary
	// primary. Reserve half the single-replica stream budget on each.
	cfg.APIServer.Subscription.MaxStreams /= len(world.nodes)
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: enrollment.Full}
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: seatName, PasswordFromEnv: passwordEnv, MaxConns: 2}
	for i, runtime := range []*pgxpool.Pool{firstRuntime, secondRuntime} {
		world.nodes[i] = world.start(t, ctx, runtime, cfg, model, enrollment, i == 0, observer.rpc)
	}
	return world
}

func membershipLatencyMember(ctx context.Context, tx pgx.Tx, user, account, owner string) (string, error) {
	var membership string
	err := tx.QueryRow(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state,invited_by)
 VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE',$3) RETURNING id`, user, account, owner).Scan(&membership)
	return membership, err
}

func (w *membershipLatencyWorld) seedTargets(t *testing.T, ctx context.Context, count int, accountB, ownerA, ownerB string) {
	t.Helper()
	// The extra recipient takes only background reads and is outside the sample.
	for i := 0; i <= count; i++ {
		user, _ := fullStartupSeedPerson(t, ctx, w.owner, "membership latency recipient")
		target := membershipLatencyTarget{user: user}
		require.NoError(t, pgx.BeginFunc(ctx, w.owner, func(tx pgx.Tx) error {
			var err error
			target.membership, err = membershipLatencyMember(ctx, tx, user, w.account, ownerA)
			if err != nil {
				return err
			}
			_, err = membershipLatencyMember(ctx, tx, user, accountB, ownerB)
			return err
		}))
		w.targets = append(w.targets, target)
	}
	repo := kanamepg.New(w.owner, nil)
	halves, err := kanamepg.NewCatalogRepo(w.owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	grants := [2]membershipLatencyGrant{
		seedMembershipLatencyProjectRole(t, ctx, repo, facts, w.account, w.projectA),
		seedMembershipLatencyProjectRole(t, ctx, repo, facts, accountB, w.projectB),
	}
	reconciler := reconcile.New(kanamepg.NewReconcileAdapter(w.owner, source), w.logger, source)
	for start := 0; start < len(w.targets); start += 32 {
		bindings, err := seedMembershipLatencyGrants(ctx, repo, grants, w.targets[start:min(start+32, len(w.targets))])
		require.NoError(t, err)
		for _, binding := range bindings {
			require.NoError(t, reconciler.ReconcileBindingForward(ctx, binding))
		}
	}
}

type membershipLatencyGrant struct {
	account string
	role    domain.RoleID
}

func seedMembershipLatencyProjectRole(t *testing.T, ctx context.Context, repo *kanamepg.Repository,
	facts *catalog.Facts, account, project string,
) membershipLatencyGrant {
	t.Helper()
	// This produces an ordinary native grant to exactly the measured project.
	rules := domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, ResourceNames: []string{project}}}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	require.NotEmpty(t, projection.Verbs)
	tx, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	role, err := tx.RolesW().Insert(ctx, domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), AccountID: domain.AccountID(account),
		Name: "latency_project_reader", Rules: rules, Permissions: projection.Permissions,
	})
	require.NoError(t, err)
	require.NoError(t, tx.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, tx.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, tx.Commit(ctx))
	return membershipLatencyGrant{account: account, role: role.ID}
}

func seedMembershipLatencyGrants(ctx context.Context, repo *kanamepg.Repository, grants [2]membershipLatencyGrant,
	targets []membershipLatencyTarget,
) ([]domain.AccessBindingID, error) {
	tx, err := repo.Writer(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	bindings := make([]domain.AccessBindingID, 0, len(targets)*len(grants))
	for _, target := range targets {
		for _, grant := range grants {
			binding, err := bindingset.Insert(ctx, tx.AccessBindingsW(), domain.AccessBinding{
				ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), SubjectType: domain.SubjectTypeUser,
				SubjectID: domain.SubjectID(target.user), RoleID: grant.role,
				ResourceType: "account", ResourceID: grant.account, Scope: domain.ScopeAccount,
				Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
			})
			if err != nil {
				return nil, err
			}
			bindings = append(bindings, binding.ID)
		}
	}
	return bindings, tx.Commit(ctx)
}

func (w *membershipLatencyWorld) start(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, cfg config.Config,
	model preparedModel, enrollment kanamepg.WriterEnrollment, install bool, observeRPC grpc.UnaryServerInterceptor,
) membershipLatencyNode {
	t.Helper()
	startup, profile, err := prepareFullStartup(ctx, cfg, runtime, w.logger)
	require.NoError(t, err)
	seat, roles, err := prepareRolePolicyPool(startup, cfg, runtime, profile)
	require.NoError(t, err)
	t.Cleanup(seat.Close)
	w.pools = append(w.pools, membershipLatencyPools{Runtime: runtime.Config().MaxConns, Writer: seat.Config().MaxConns})
	if install {
		require.NoError(t, kanamepg.New(w.owner, nil).EnrollMembershipAccess(ctx, kanamepg.New(seat, nil), enrollment))
	}
	primary := kanamepg.New(runtime, nil)
	var pin grpc.UnaryServerInterceptor
	if enrollment.Full {
		require.NotNil(t, profile)
		primary, model = profile.primary, profile.model
		pin, err = authorizeapp.PublicationUnary(profile.publication.store)
		require.NoError(t, err)
		worker, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- runPublishedAuthorization(worker, profile.publication.store, profile.publication.poll, w.logger)
		}()
		t.Cleanup(func() {
			stop()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("published authorization worker did not stop")
			}
		})
	}
	ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	decisions := kanamepg.NewPrimaryAccountDecisions(runtime, model.plans)
	marks := personmarks.New(runtime)
	gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, model.plans), marks)
	project := projectapp.NewGetProjectUseCase(decisions.PublicViews(primary)).WithRelationStore(gates)
	svcs := &services{
		membershipHandler: membershipapp.NewHandler(membershipapp.NewGetMembershipUseCase(decisions), nil, nil, nil),
		projectHandler:    projectapp.NewHandler(nil, nil, nil, project, nil),
		ownGates:          gates,
	}
	svcs.wireMembershipAccess(primary, ops, profile, roles, seat, enrollment.Bundle)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: chainIssuer, Audience: chainAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: w.verification, Revocations: kanamepg.NewMintedTokenRevocationRepo(runtime),
		RevocationCacheTTL: 2 * time.Second,
	})
	require.NoError(t, err)
	permissions, err := seed.LoadPermissionRegistry(startup, w.logger)
	require.NoError(t, err)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented).WithModuleRoster(testModuleRoster())
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
		SelfCheck: gates, ObjectDecisions: decisions, PositiveTTL: cfg.AuthZ.CacheTTL, Logger: w.logger,
	})
	require.NoError(t, err)
	latency, err := grpcsrv.NewServerLatency(metrics.NewRegistry().Registerer())
	require.NoError(t, err)
	chain, _, err := publicListenerChain(fwdCfg(acrTestGatewaySAN), w.logger, latency, permissions, reader, policy,
		authzguard.NewAddressGate(marks), door, pin, ops.PublicReads())
	require.NoError(t, err)
	if observeRPC != nil {
		chain = append([]grpc.UnaryServerInterceptor{observeRPC}, chain...)
	}
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(chain...))
	registerPublicServices(server, svcs, ops.PublicReads())
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return membershipLatencyNode{membership: iamv1.NewMembershipServiceClient(conn), projects: iamv1.NewProjectServiceClient(conn),
		operations: operationpb.NewOperationServiceClient(conn)}
}

func membershipLatencySigning(t *testing.T) (chainKeys, func(string, string, string, time.Time) string) {
	t.Helper()
	material, err := signingkeygen.Generate(domain.SigningAlgES256)
	require.NoError(t, err)
	key, err := jwt.ParseECPrivateKeyFromPEM(material.PrivateKeyPEM)
	require.NoError(t, err)
	keys := chainKeys{keys: []domain.PublishedKey{{KID: domain.KeyID(chainKID), Algorithm: domain.SigningAlgES256, PublicKeyPEM: material.PublicKeyPEM}}}
	mint := func(user, issuance, acr string, now time.Time) string {
		t.Helper()
		claims := jwt.MapClaims{
			"iss": chainIssuer, "sub": user, "aud": []string{chainAudience}, "acr": acr, "jti": issuance,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
			domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: user,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["kid"], token.Header["typ"] = chainKID, tokenpolicy.TokenTypeAccess
		raw, err := token.SignedString(key)
		require.NoError(t, err)
		return raw
	}
	return keys, mint
}

// Synthetic issuance uses real session, code and access issuance repositories.
// The fixture stamps the accepted second factor directly through the session
// writer. The timing claim covers neither factor verification nor the issuer.
func (w *membershipLatencyWorld) bearer(t *testing.T, ctx context.Context, user string, operator bool) string {
	t.Helper()
	now := time.Now().UTC()
	scope := domain.OperationScope{Global: true}
	if operator {
		scope = domain.OperationScope{AccountID: domain.AccountID(w.account)}
	}
	session := domain.HumanSession{
		ID: domain.HumanSessionID(ids.NewHyphenID(domain.HumanSessionIDPrefix)), UserID: domain.UserID(user),
		AuthenticatedAt: now.Add(-time.Minute), LastPresentedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		AssuranceLevel: "1", PresentedMethods: []string{"password"}, OperationScope: scope,
	}
	sessions := kanamepg.NewHumanSessionRepo(w.owner)
	tx, err := sessions.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	bearer, err := domain.NewSessionBearer()
	require.NoError(t, err)
	require.NoError(t, tx.InsertSession(ctx, session, bearer.Digest()))
	require.NoError(t, tx.RememberFirstAuthentication(ctx, session.UserID, session.AuthenticatedAt))
	require.NoError(t, tx.Commit(ctx))
	acr := "1"
	if operator {
		step, err := sessions.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = step.Rollback(context.WithoutCancel(ctx)) }()
		fresh, err := domain.NewSessionBearer()
		require.NoError(t, err)
		acr = "2"
		_, err = step.PresentInSession(ctx, session.ID, []string{"totp"}, acr, fresh.Digest(),
			humansession.PresentationTime{At: now, TOTP: humansession.ConfirmTOTPStepUp})
		require.NoError(t, err)
		require.NoError(t, step.Commit(ctx))
	}
	family, jti := ids.NewHyphenID("tfm"), ids.NewID("tok")
	digest := sha256.Sum256([]byte(family))
	code := hex.EncodeToString(digest[:])
	ceremony := kanamepg.NewOAuthCeremonyRepo(w.owner)
	require.NoError(t, ceremony.IssueAuthorizationCode(ctx, kanamepg.NewAuthorizationCode{
		Context:    domain.CeremonyContext{FamilyID: family, ClientID: w.client, UserID: user, SessionID: string(session.ID), Scope: []string{"openid"}},
		CodeDigest: code, RedirectURI: membershipLatencyRedirect, CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]),
		CodeChallengeMethod: domain.PKCEMethodS256, ACR: acr, TTL: time.Minute,
	}))
	consumed, err := ceremony.ConsumeAuthorizationCode(ctx, code)
	require.NoError(t, err)
	require.EqualValues(t, 1, consumed)
	require.NoError(t, ceremony.RecordAccessToken(ctx, jti, family, now, now.Add(10*time.Minute)))
	return w.mint(user, jti, acr, now)
}
