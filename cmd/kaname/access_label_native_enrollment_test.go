// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type nativeAccessLabelGiven struct {
	preparePeople func(*testing.T, *installationNativeWorld)
	subjectCount  int
	nested        bool
	reader        *ceremonyWorld
	subjects      []string
	controls      []string
	authority     nativeAccessLabelAuthority
}

func (g *nativeAccessLabelGiven) prepare(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	// Prepare identities before signed account creation takes ownership of INSERT.
	if g.preparePeople != nil {
		g.preparePeople(t, f)
	} else {
		g.prepareAccessLabelPeople(t, f)
	}
	// A custom nested Given already supplies the original account facts in
	// the native Child fixture. The default nested scene needs them too.
	if !g.nested || g.preparePeople == nil {
		seedNativeAccessLabelAccountFacts(t, f)
	}
	if g.nested {
		seedNativeAccessLabelRegistryIdentity(t, f)
	}
	g.authority = enrollNativeAccessLabelAuthority(t, f, g.nested)
}

func (g *nativeAccessLabelGiven) prepareAccessLabelPeople(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	newPerson := func() *ceremonyWorld {
		person := &ceremonyWorld{t: t, id: "ACCESS-LABEL-NATIVE-READER", ctx: f.given.ctx, pool: f.given.pool,
			logs: &lockedBuffer{}, clientAudiences: []string{"https://kaname.local"}}
		person.seedPerson()
		return person
	}
	g.reader = newPerson()
	g.reader.markPerson()
	g.reader.session = g.reader.seedSession("2")
	g.reader.ic1 = g.reader.seedClient("access-label-native-reader", domain.InteractiveClientActive, []string{lineA1R})
	g.subjects = []string{string(g.reader.user)}
	for len(g.subjects) < g.subjectCount {
		g.subjects = append(g.subjects, string(newPerson().user))
	}
	if g.nested {
		g.controls = []string{string(newPerson().user), string(newPerson().user)}
	}
}

func seedNativeAccessLabelRegistryIdentity(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	ctx, pool := f.given.ctx, f.given.pool
	// The account-writer plan addresses the deterministic module identity.
	// Materialize only that identity before the service-account Create guard
	// is installed. Native serve issues the actual account-scoped authority.
	registry := &manifest.Manifest{Module: "registry", Seed: &manifest.Seed{ServiceAccounts: []manifest.ServiceAccount{{
		Name: "kacho-registry", Account: "system", Description: "Registry resource registration writer",
	}}}}
	seed, err := moduleseed.NewApplier(kanamepg.NewModuleSeedWriteRepo(pool)).ApplyAll(ctx, []*manifest.Manifest{registry})
	require.NoError(t, err)
	require.Len(t, seed.Reports, 1)
	require.Equal(t, 1, seed.Reports[0].WrittenAccounts)
	registryID := authzguard.ServiceAccountIDForService("registry")
	var account string
	require.NoError(t, pool.QueryRow(ctx, `SELECT account_id FROM kaname.service_accounts WHERE id=$1 AND enabled`, registryID).Scan(&account))
	require.Equal(t, f.baseline.SystemID, account)
	requireNativeAuthority(t, f.given, "service_account", registryID, 0)
}

func (g *nativeAccessLabelGiven) readerBearer(t *testing.T, f *installationNativeWorld) string {
	t.Helper()
	r := g.reader
	credential, err := f.wire.ExchangeOperator(f.given.ctx, installruntime.OperatorGiven{UserID: string(r.user),
		SessionID: string(r.session.id), SessionBearer: r.session.bearer.CookieValue(), ClientID: r.ic1.rec.ClientID, ClientSecret: r.ic1.secret, RedirectURI: lineA1R})
	require.NoError(t, err)
	f.secrets = append(f.secrets, r.session.bearer.CookieValue(), r.ic1.secret, credential.Bearer())
	require.NotEqual(t, f.given.user, r.user)
	requireNativeAuthority(t, r, "user", string(r.user), 0)
	return credential.Bearer()
}

type nativeAccessLabelAuthority struct {
	runtime, executor *pgx.ConnConfig
	seedOwner         *nativeRIDProtectedAuthority
}

func enrollNativeAccessLabelAuthority(t *testing.T, f *installationNativeWorld, nested bool) nativeAccessLabelAuthority {
	t.Helper()
	ctx, owner := f.given.ctx, f.given.pool
	runtime := provisionNativeRuntime(t, f, filepath.Join(f.session.Root, "access-label-runtime-grants.log"))
	executor := runtime.Copy()
	executor.User, executor.Password = fullStartupRestrictedLogin(t, ctx, owner)
	f.secrets = append(f.secrets, executor.Password)
	privileged := kanamepg.New(owner, nil)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	require.NoError(t, privileged.StageAuthorityBundle(ctx, bundle))
	require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	// The documented owner entry points retain separate function ACLs for the
	// normal daemon and the seat that creates C and issues its standing key.
	_, err := owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtime.User, executor.User)
	require.NoError(t, err, "configure native writer LOGINs")
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		// These installers consume the same owner drain. LOGIN setup and key
		// enrollment each acquire their own drain in a fresh transaction.
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`, runtime.User, executor.User); err != nil {
			return err
		}
		if nested {
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, runtime.User, executor.User); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`, runtime.User, executor.User)
			return err
		}
		return nil
	}), "enroll Gen1 mutation writers")
	bootstrapPin := nativeAccessLabelBootstrapPin(t, f.session.Environment)
	_, err = owner.Exec(ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,$3)`, runtime.User, executor.User, bootstrapPin)
	require.NoError(t, err, "enroll Gen1 service account key writer")
	var active bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT a.phase='active' AND p.enforcement='strict'
		AND c.required_contract=1 AND c.staged_contract=1
		FROM kaname.authority_semantic_identity a CROSS JOIN kaname.authority_writer_protocol p
		CROSS JOIN kaname.authority_writer_contract c WHERE a.singleton AND p.singleton AND c.singleton`).Scan(&active))
	require.True(t, active, "C requires an active Gen1 handoff")
	primaryPool := nativeAccessLabelLoginPool(t, f, runtime)
	seatPool := nativeAccessLabelLoginPool(t, f, executor)
	defer primaryPool.Close()
	defer seatPool.Close()
	require.NotEqual(t, runtime.User, executor.User)
	for _, pool := range []*pgxpool.Pool{primaryPool, seatPool} {
		var login string
		require.NoError(t, pool.QueryRow(ctx, `SELECT session_user::text WHERE current_user=session_user`).Scan(&login))
		require.Equal(t, pool.Config().ConnConfig.User, login)
		require.NotEqual(t, owner.Config().ConnConfig.User, login)
		require.NoError(t, kanamepg.New(pool, nil).ValidateAuthorityRuntime(ctx))
	}
	primary, seat := kanamepg.New(primaryPool, nil), kanamepg.New(seatPool, nil)
	handoff, err := primary.LoadAuthorityBundle(ctx, model.text, model.report.KeyTerms...)
	require.NoError(t, err)
	require.Equal(t, bundle.Identity(), handoff.Identity())
	var adminPreflight bool
	require.NoError(t, primaryPool.QueryRow(ctx, `SELECT has_function_privilege(current_user,
		'kaname.authority_cluster_admin_preflight_v4(text,text,text)','EXECUTE')`).Scan(&adminPreflight))
	require.True(t, adminPreflight)
	var enrolled bool
	require.NoError(t, seatPool.QueryRow(ctx, `SELECT kaname.authority_role_actor_login_ready_v1()`).Scan(&enrolled))
	require.True(t, enrolled)
	bindingWriter, err := kanamepg.NewEnrolledBindingMetadataWriter(ctx, primary, seat, handoff)
	require.NoError(t, err, "binding metadata writer must be enrolled")
	_, err = kanamepg.NewEnrolledGroupMetadataWriter(ctx, bindingWriter)
	require.NoError(t, err, "group metadata writer must be enrolled before native serve")
	creation, err := kanamepg.NewStagedServiceAccountCreation(ctx, primary, seat, handoff)
	require.NoError(t, err)
	require.NotNil(t, creation)
	_, err = kanamepg.NewStagedSAKeyIssueWriter(ctx, primary, seat, handoff)
	require.NoError(t, err)
	a := newNativeAccessLabelAuthority(t, f, runtime, executor)
	enrollment, approval := a.stageModuleSeed(t, f, "--gen1", "--image-only")
	requireRIDStockSeedApproval(t, enrollment, approval)
	return a
}

func newNativeAccessLabelAuthority(t *testing.T, f *installationNativeWorld, runtime, executor *pgx.ConnConfig) nativeAccessLabelAuthority {
	t.Helper()
	a := nativeAccessLabelAuthority{runtime: runtime, executor: executor}
	ownerDSN := f.given.pool.Config().ConnString()
	executorURL, err := url.Parse(ownerDSN)
	require.True(t, err == nil && (executorURL.Scheme == "postgres" || executorURL.Scheme == "postgresql") && executorURL.Host != "",
		"migration owner connection must use the fixture PostgreSQL URL")
	executorURL.User = url.UserPassword(executor.User, executor.Password)
	migrator := os.Getenv("KANAME_RID_MIGRATOR")
	a.seedOwner = &nativeRIDProtectedAuthority{
		nativeAccessLabelAuthority: a,
		migrator:                   migrator,
		migratorSHA256:             publicationNativeDigest(t, migrator),
		ownerDSN:                   ownerDSN,
		executorDSN:                executorURL.String(),
	}
	return a
}

func (a nativeAccessLabelAuthority) stageModuleSeed(t *testing.T, f *installationNativeWorld, args ...string) ([]byte, []byte) {
	t.Helper()
	enrollment := a.seedOwner.runOwner(t, f, "enroll-module-seed", a.seedOwner.enrollmentArgs(args...)...)
	approval := a.seedOwner.runOwner(t, f, "stage-module-seed", args...)
	return enrollment, approval
}

func (a nativeAccessLabelAuthority) stagePublishedModuleSeed(t *testing.T, f *installationNativeWorld, source ...string) {
	t.Helper()
	head, err := kanamepg.NewCatalogRepo(f.given.pool).LoadActivePublication(f.given.ctx)
	require.NoError(t, err)
	publication := []string{"--full", "--publication", "--expected-revision", strconv.FormatInt(head.Revision, 10),
		"--expected-digest", head.Digest}
	// Enrollment selects the publication itself. Approval also selects the
	// exact set of mounted documents that the participant will apply.
	a.seedOwner.runOwner(t, f, "enroll-module-seed", a.seedOwner.enrollmentArgs(publication...)...)
	a.seedOwner.runOwner(t, f, "stage-module-seed", append(publication, source...)...)
}

func nativeAccessLabelBootstrapPin(t *testing.T, environment []string) string {
	t.Helper()
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		if name == "KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM" {
			privateKey, err := jwt.ParseECPrivateKeyFromPEM([]byte(value))
			require.NoError(t, err)
			der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			require.NoError(t, err)
			digest := sha256.Sum256(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			return hex.EncodeToString(digest[:])
		}
	}
	t.Fatal("native bootstrap signing key is required to pin existing mint configuration")
	return ""
}

func nativeAccessLabelLoginPool(t *testing.T, f *installationNativeWorld, login *pgx.ConnConfig) *pgxpool.Pool {
	t.Helper()
	config := f.given.pool.Config()
	config.ConnConfig = login.Copy()
	config.AfterConnect = nil
	pool, err := pgxpool.NewWithConfig(f.given.ctx, config)
	require.NoError(t, err)
	return pool
}

func (a nativeAccessLabelAuthority) gen1Environment(base []string, appName string) []string {
	const passwordEnv = "KANAME_ACCESS_LABEL_GEN1_WRITER_PASSWORD"
	return nativeAccessLabelEnvironment(base, map[string]string{
		"KANAME_DB_USER":                                              a.runtime.User,
		"KANAME_DB_PASSWORD":                                          a.runtime.Password,
		"KANAME_AUTHORITY_PROTOCOL__PARTICIPATION":                    "participant",
		"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS":                   "false",
		"KANAME_REPOSITORY__POSTGRES__MAX_CONNS":                      "8",
		"KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET":                 "2",
		"KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__USER":              a.executor.User,
		"KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__PASSWORD_FROM_ENV": passwordEnv,
		"KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__MAX_CONNS":         "4",
		passwordEnv: a.executor.Password,
		"PGAPPNAME": appName,
	})
}

func (a nativeAccessLabelAuthority) startBase(t *testing.T, f *installationNativeWorld) (*installruntime.Process, error) {
	t.Helper()
	const appName = "access-label-base"
	previous := f.session.Environment
	f.session.Environment = a.gen1Environment(previous, appName)
	defer func() { f.session.Environment = previous }()
	process, err := f.session.StartBase(f.given.ctx, f.writerPlan)
	if err == nil {
		a.requireProcessLogins(t, f, appName)
	}
	return process, err
}

func (a nativeAccessLabelAuthority) requireProcessLogins(t *testing.T, f *installationNativeWorld, appName string) {
	t.Helper()
	var logins []string
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT array_agg(DISTINCT usename::text ORDER BY usename::text)
		FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND application_name=$1`, appName).Scan(&logins))
	require.ElementsMatch(t, []string{a.runtime.User, a.executor.User}, logins, "native process must use the enrolled DB LOGINs")
}

func (a nativeAccessLabelAuthority) applyNestedFullDelivery(t *testing.T, f *installationNativeWorld, input installruntime.RIDDeliveryFixture) *installruntime.Process {
	t.Helper()
	dir := a.prepareGen1Delivery(t, f, input)
	// The ordinary Registry account grant needs the FULL Binding.Create writer.
	nestedAuthorityAction(t, f, "close")
	for _, action := range []string{"stage-full", "activate-full", "verify-full"} {
		nestedAuthorityAction(t, f, action, "--manifest-dir", dir)
	}
	a.stageModuleSeed(t, f, "--full", "--manifest-dir", dir)

	const appName = "access-label-nested-full-delivery"
	previous := f.session.Environment
	f.session.Environment = nativeAccessLabelEnvironment(a.gen1Environment(previous, appName), map[string]string{
		"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS": "true",
	})
	defer func() { f.session.Environment = previous }()
	process, err := f.session.StartMountedCatalogOnly(f.given.ctx, input, f.writerPlan, dir)
	require.NoError(t, err)
	require.NoError(t, process.OwnsListeners(installruntime.DefaultNativePorts().All()...))
	f.requireRegistrationWriterPlan(t, f.writerPlan)
	a.requireProcessLogins(t, f, appName)
	return process
}

func (a nativeAccessLabelAuthority) prepareGen1Delivery(t *testing.T, f *installationNativeWorld, input installruntime.RIDDeliveryFixture) string {
	t.Helper()
	ctx := f.given.ctx
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)
	dir := filepath.Join(f.session.Root, "nested-gen1-delivery")
	_, err = input.Write(dir, false)
	require.NoError(t, err)
	delivery, err := manifest.LoadDelivered(dir)
	require.NoError(t, err)
	require.Len(t, delivery.Manifests, 1)
	// Apply the new catalog under the current participant before staging its
	// exact new model. The next serve applies the Registry roles and
	// scoped registration writer plan on that model.
	pool := nativeAccessLabelLoginPool(t, f, a.runtime)
	defer pool.Close()
	census, err := modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(pool)).ApplyAll(ctx, delivery.Manifests)
	require.NoError(t, err)
	require.Equal(t, 1, census.Applied)
	owner := kanamepg.New(f.given.pool, nil)
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	config := filepath.Join(f.session.Root, "nested-gen1-owner.yaml")
	require.NoError(t, os.WriteFile(config, []byte("{}\n"), 0600))
	environment := publicationNativeEnvironment(f.session.Environment, map[string]string{"KANAME_CONFIG_PATH": config})
	migrator := os.Getenv("KANAME_RID_MIGRATOR")
	_ = publicationNativeDigest(t, migrator)
	for _, action := range []string{"stage", "activate"} {
		startPublicationOwnerCommand(t, ctx, f.session.Root, "nested-gen1-"+action, environment, migrator,
			"authority-bundle", action, "--manifest-dir", dir).await(t, 90*time.Second)
	}
	model, err := prepareComposedModel(slog.Default(), delivery.Manifests)
	require.NoError(t, err)
	_, err = kanamepg.New(pool, nil).LoadAuthorityBundle(ctx, model.text, model.report.KeyTerms...)
	require.NoError(t, err)
	return dir
}

func seedNativeAccessLabelAccountFacts(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	ctx := f.given.ctx
	account := domain.Account{ID: domain.AccountID(f.tenantID), OwnerUserID: f.given.user}
	writer, err := kanamepg.New(f.given.pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
	var tuples []service.RelationTuple
	for _, fact := range account.StructuralFacts() {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	require.NoError(t, writer.EmitFGARelationWrite(ctx, tuples))
	require.NoError(t, writer.Commit(ctx))
}
