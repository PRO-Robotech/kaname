// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package publicreadmodule_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"

	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	namedSignedItem = "signed-named-pointer-item"
	namedAuditCheck = "test_signed_named_pointer_audit_rejection"
)

// Обработчик скрывает ошибку БД. Трассировщик подтверждает исход SQL,
// сохраняя обычное преобразование ошибки на границе API.
type namedAuditTrace struct{ rejected atomic.Bool }

func (*namedAuditTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (tr *namedAuditTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var e *pgconn.PgError
	if errors.As(data.Err, &e) && e.Code == "23514" && e.ConstraintName == namedAuditCheck {
		tr.rejected.Store(true)
	}
}

func TestNamedPointer_SignedRegistrationCommitAndLateRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	observer, err := pgxpool.New(ctx, pgtest.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(observer.Close)
	w := &p2{
		t: t, ctx: ctx, pool: observer, repo: kanamepg.New(observer, nil),
		usrA: ids.NewID(domain.PrefixUser), accA: ids.NewID(domain.PrefixAccount), prjA: ids.NewID(domain.PrefixProject),
	}
	w.seedTenant()
	trace := &namedAuditTrace{}
	handler, contract := namedSignedRegistrar(t, w, trace)

	listener := bufconn.Listen(1 << 20)
	// Серверный перехватчик задаёт модульную идентичность для тестового соединения.
	server := grpc.NewServer(grpc.UnaryInterceptor(func(rpcCtx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		peer := grpcsrv.WithCertIdentityIn(contract.Context(rpcCtx), grpcsrv.NewTrustDomain("kaname.test"),
			"spiffe://kaname.test/ns/modules/sa/kacho-probemod", true)
		return next(peer, req)
	}))
	iamv1.RegisterInternalIAMServiceServer(server, handler)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		<-serveDone
	})
	conn, err := grpc.NewClient("passthrough:///signed-named-pointer",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := iamv1.NewInternalIAMServiceClient(conn)

	var version time.Time
	require.NoError(t, observer.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&version))
	box, err := client.RegisterResource(ctx, &iamv1.RegisterResourceRequest{
		Object: pmBoxType + ":" + pmB1, SubjectId: "project:" + w.prjA, Relation: "project",
		ParentProjectId: w.prjA, ParentAccountId: w.accA,
		ParentChain:   []string{"project:" + w.prjA, "account:" + w.accA},
		SourceVersion: timestamppb.New(version.Add(-time.Microsecond)),
	})
	require.NoError(t, err, "подписанная регистрация родительского ящика")
	require.NotNil(t, box)
	item := namedRequest(w, namedSignedItem)
	item.SourceVersion = timestamppb.New(version)

	_, err = observer.Exec(ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT `+namedAuditCheck+`
 CHECK (event_payload#>>'{object,id}' IS DISTINCT FROM '`+namedSignedItem+`')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := observer.Exec(ctx, `ALTER TABLE kaname.audit_outbox DROP CONSTRAINT IF EXISTS `+namedAuditCheck)
		if err != nil {
			t.Errorf("снять тестовое ограничение аудита: %v", err)
		}
	})
	before := namedSignedSnapshot(t, w)
	response, err := client.RegisterResource(ctx, item)
	require.Equal(t, codes.Internal, status.Code(err), "%v", err)
	require.Nil(t, response)
	require.True(t, trace.rejected.Load(), "подписанная запись дошла до поздней проверки строки аудита")
	require.Equal(t, before, namedSignedSnapshot(t, w), "отклонённая регистрация откатывает зеркало, цепочку, область, claim, факт и журналы")

	_, err = observer.Exec(ctx, `ALTER TABLE kaname.audit_outbox DROP CONSTRAINT `+namedAuditCheck)
	require.NoError(t, err)
	response, err = client.RegisterResource(ctx, item)
	require.NoError(t, err, "фиксация того же запроса и той же конечной версии")
	require.NotNil(t, response)

	var project, account, scopeProject, scopeAccount string
	var mirrorVersion time.Time
	var scopeCount int
	require.NoError(t, observer.QueryRow(ctx, `SELECT m.parent_project_id,m.parent_account_id,m.source_version,s.project_id,s.account_id,count(*) OVER ()
 FROM kaname.resource_mirror m JOIN kaname.resource_registration_scope s ON s.object_id=m.object_id
 WHERE m.object_type='probemod.items' AND s.object_type=$1 AND m.object_id=$2`, pmItemType, namedSignedItem).
		Scan(&project, &account, &mirrorVersion, &scopeProject, &scopeAccount, &scopeCount))
	require.Equal(t, w.prjA, project)
	require.Equal(t, w.accA, account)
	require.Equal(t, w.prjA, scopeProject)
	require.Equal(t, w.accA, scopeAccount)
	require.Equal(t, 1, scopeCount)
	require.True(t, version.Equal(mirrorVersion))

	rows, err := observer.Query(ctx, `SELECT parent_type||':'||parent_id FROM kaname.resource_parent_edge
 WHERE object_type=$1 AND object_id=$2 ORDER BY depth`, pmItemType, namedSignedItem)
	require.NoError(t, err)
	chain, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Equal(t, []string{pmBoxType + ":" + pmB1, "project:" + w.prjA, "account:" + w.accA}, chain)

	var active, versionless bool
	var claimVersion, factVersion time.Time
	require.NoError(t, observer.QueryRow(ctx, `SELECT active,versionless,source_version
 FROM kaname.resource_registration_pointer WHERE module='probemod' AND (object_type,object_id,relation,subject)=($1,$2,$3,$4)`,
		pmItemType, namedSignedItem, item.GetRelation(), item.GetSubjectId()).Scan(&active, &versionless, &claimVersion))
	require.True(t, active)
	require.False(t, versionless)
	require.True(t, version.Equal(claimVersion))
	require.NoError(t, observer.QueryRow(ctx, `SELECT source_version FROM kaname.relation_fact
 WHERE (object_type,object_id,relation,subject)=($1,$2,$3,$4) AND condition_name='' AND condition_params='{}'::jsonb`,
		pmItemType, namedSignedItem, item.GetRelation(), item.GetSubjectId()).Scan(&factVersion))
	require.True(t, version.Equal(factVersion))
	var auditRows int
	require.NoError(t, observer.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type='iam.resource_registration.registered' AND event_payload#>>'{object,id}'=$1`, namedSignedItem).Scan(&auditRows))
	require.Equal(t, 1, auditRows)

	t.Run("signed withdrawal and new versionless registration", func(t *testing.T) {
		withdrawnAt := version.Add(time.Microsecond)
		_, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
			SubjectId: item.GetSubjectId(), Relation: item.GetRelation(), Object: item.GetObject(),
			SourceVersion: timestamppb.New(withdrawnAt),
		})
		require.NoError(t, err)
		require.Zero(t, namedCount(t, w, namedSignedItem))
		item.SourceVersion = nil
		_, err = client.RegisterResource(ctx, item)
		require.NoError(t, err)
		var fresh, unversioned bool
		var fence time.Time
		require.NoError(t, observer.QueryRow(ctx, `SELECT p.active, p.versionless, p.source_version
 FROM kaname.resource_registration_pointer p JOIN kaname.relation_fact f
 USING (object_type,object_id,relation,subject)
 WHERE p.module='probemod' AND (p.object_type,p.object_id,p.relation,p.subject)=($1,$2,$3,$4)`,
			pmItemType, namedSignedItem, item.GetRelation(), item.GetSubjectId()).Scan(&fresh, &unversioned, &fence))
		require.True(t, fresh)
		require.True(t, unversioned)
		require.True(t, withdrawnAt.Equal(fence))
	})
}

func namedSignedSnapshot(t *testing.T, w *p2) string {
	t.Helper()
	var auditAndReceipts string
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM kaname.audit_outbox x),
 (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM kaname.producer_source_receipt x),
 (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM kaname.resource_registration_retirement x))::text`).Scan(&auditAndReceipts))
	return namedSnapshot(t, w) + "\n" + auditAndReceipts
}

func namedSignedRegistrar(t *testing.T, w *p2, trace pgx.QueryTracer) (*internaliam.Handler, *kanamepg.FullWriterContract) {
	t.Helper()
	ctx := w.ctx
	m, err := probemodManifest()
	require.NoError(t, err)
	err = catalogfixture.ApplyDelivery(ctx, modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(w.pool)), m)
	require.NoError(t, err)
	composed, report, err := modelcompose.Compose(authzmodel.DSL, []*manifest.Manifest{m})
	require.NoError(t, err)
	halves, err := kanamepg.NewCatalogRepo(w.pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, composed, halves, granteffect.ProjectorVersion, report.KeyTerms...)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	roster := namedInstallSignedWriter(t, w)

	require.NoError(t, w.repo.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, w.repo.ActivateFullAuthorityBundle(ctx, bundle))
	runtime := namedOpenSignedLogin(t, w, "", trace)
	roleLogin := namedOpenSignedLogin(t, w, runtime.Config().ConnConfig.User, trace)
	repo := kanamepg.New(runtime, nil)
	installed, err := repo.LoadAuthorityBundle(ctx, composed, report.KeyTerms...)
	require.NoError(t, err)
	require.Equal(t, bundle.Identity(), installed.Identity())
	contract, err := kanamepg.NewFullWriterContract(ctx, repo, installed)
	require.NoError(t, err)
	repo, err = repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	roleRepo := kanamepg.New(roleLogin, nil)
	roleContract, err := kanamepg.NewFullWriterContract(ctx, roleRepo, installed)
	require.NoError(t, err)
	roleRepo, err = roleRepo.WithFullWriterContract(roleContract)
	require.NoError(t, err)
	role, err := kanamepg.NewRolePolicyWriters(ctx, repo, roleRepo, installed)
	require.NoError(t, err)

	door := authzcascade.WrapAdmitted(relverdict.NewAsker(runtime), personmarks.New(runtime))
	gate := authzguard.NewRelationWriteGate(door).WithModuleRoster(roster)
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, repo, installed, gate)
	require.NoError(t, err)
	runner, err = runner.WithInstalledFirstRegistration(ctx, role)
	require.NoError(t, err)
	require.True(t, runner.CanRegisterInitialAccessLabels())
	runner, err = runner.WithFullPublicationExecutor(ctx, role)
	require.NoError(t, err)
	objects, err := runner.NewObjectReconciler(nil)
	require.NoError(t, err)
	uc := internaliam.NewRegisterResourceUseCase(
		kanamepg.NewFGAOutboxEmitter(), kanamepg.NewResourceMirrorEmitter(),
		kanamepg.NewRegistrationTxBeginner(runtime), kanamepg.NewCatalogTypeReader(),
		kanamepg.NewPublicReadPublisher(),
		accessbindingapp.NewUnregisteredKeyWithdrawal(kanamepg.NewUnregisteredKeyStore(), catalog.Fixed{F: facts}),
		kanamepg.NewRegistrationAudit(), kanamepg.NewRegistrationScopeReader(),
	).RequireSignedResourceDecisions().WithRegistrationAuthority(gate).WithObjectReconciler(objects, nil)
	require.NoError(t, uc.WithResourceDecisionRunner(runner))
	return internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).WithResourceRegistrar(uc, gate), contract
}

func namedInstallSignedWriter(t *testing.T, w *p2) moduleidentity.Roster {
	t.Helper()
	ctx := w.ctx
	roster, err := moduleidentity.Parse([]string{"modules/kacho-probemod=module-writer"})
	require.NoError(t, err)
	serviceID := authzguard.ServiceAccountIDForService("probemod")
	writer, err := w.repo.Writer(ctx)
	require.NoError(t, err)
	defer writer.Rollback(context.Background())
	_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(serviceID), AccountID: domain.AccountID(w.accA),
		Name: "kacho-probemod", Description: "named-pointer integration producer",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(w.pool), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{
			{AssignmentID: "named-pointer-probemod", AccountID: w.accA, Module: "probemod"},
		}}))

	// В этом изолированном мире установка даёт модулю запись в аккаунт.
	// Отдельная штатная выдача нужна для проверки Grant унаследованных эффектов.
	tx, err := w.pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	_, created, err := kanamepg.NewClusterAdminGrantWriter(w.pool).Grant(ctx, tx, domain.GrantSubjectTypeServiceAccount,
		domain.SubjectID(serviceID), w.usrA)
	require.NoError(t, err)
	require.True(t, created)
	project := domain.Project{ID: domain.ProjectID(w.prjA), AccountID: domain.AccountID(w.accA)}
	account := domain.Account{ID: project.AccountID, OwnerUserID: domain.UserID(w.usrA)}
	tuples := []service.RelationTuple{{User: "service_account:" + serviceID, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID}}
	for _, fact := range append(account.StructuralFacts(), project.StructuralFacts()...) {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, tuples))
	require.NoError(t, tx.Commit(ctx))
	return roster
}

func namedOpenSignedLogin(t *testing.T, w *p2, pairedRuntime string, trace pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	login := "named_pointer_" + strings.ReplaceAll(ids.NewID("rol"), "-", "_")
	quoted := pgx.Identifier{login}.Sanitize()
	password := ids.NewID("pwd")
	_, err := w.pool.Exec(w.ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = w.pool.Exec(ctx, "DROP OWNED BY "+quoted)
		_, _ = w.pool.Exec(ctx, "DROP ROLE "+quoted)
	})
	if pairedRuntime == "" {
		_, err = w.pool.Exec(w.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, login)
	} else {
		_, err = w.pool.Exec(w.ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, pairedRuntime, login)
	}
	require.NoError(t, err)
	cfg := w.pool.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login, password
	if cfg.ConnConfig.Tracer != nil {
		trace = multitracer.New(cfg.ConnConfig.Tracer, trace)
	}
	cfg.ConnConfig.Tracer = trace
	cfg.AfterConnect = nil
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var current, session string
	require.NoError(t, pool.QueryRow(w.ctx, `SELECT current_user,session_user`).Scan(&current, &session))
	require.Equal(t, login, current)
	require.Equal(t, login, session)
	return pool
}
