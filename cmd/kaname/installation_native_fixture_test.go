// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/status"
)

// installationNativeWorld — настоящий путь F0→O→C→полная поставка. Его единственный
// вставленный Given — ранее утверждённые начальные пользователь/сессия/клиент. Помощники
// модели/посева/начальной настройки в тестовом процессе не выполняются: все эти шаги идут
// внутри зафиксированного нативного производственного файла с настоящей цепочкой слушателей.
type installationNativeWorld struct {
	given              *ceremonyWorld
	stand              *installruntime.NativeStand
	session            *installruntime.Session
	wire               *installruntime.Wire
	operator           *installruntime.VerifiedOperator
	creator            *installruntime.StandingCreator
	base               *installruntime.Process
	secrets            []string
	baseline           nativeBaseline
	tenantID           string
	credentialDigest   [32]byte
	lastPublic         nativePublicReceipt
	publicReadSequence int
	writerPlan         *installruntime.RegistrationWriterPlan
	settleIssuedKeys   bool
	stockLegacyGroup   json.RawMessage
	stockCatalog       json.RawMessage
	consumerAdmission  *rid11ConsumerAdmissionWatch
	protectedAuthority *nativeRIDProtectedAuthority
	srci04RecipientID  string
}

func newInstallationNativeWorld(t *testing.T) *installationNativeWorld {
	return newInstallationNativeWorldLifetimes(t, 7200, "")
}

func newRID02NativeWorld(t *testing.T) *installationNativeWorld {
	t.Helper()
	return newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{rid02Diagnostics: true})
}

// Различаются только штатные заявленные сроки удостоверяющего материала; все политики допуска и полномочий
// сохраняются. Пустой accessTTL сохраняет профиль стенда.
func newInstallationNativeWorldLifetimes(t *testing.T, keyTTL int64, accessTTL string) *installationNativeWorld {
	return newInstallationNativeWorldProfile(t, keyTTL, accessTTL, false)
}

// Профиль записи готовит только существующие PKI/состав модуля. Окружение манифеста
// удаляется ниже: F0 и его проверки штатного состояния/отсутствия поставки сохраняются,
// а настоящий последующий полный serve выполняет первую установку.
func newInstallationNativeWorldProfile(t *testing.T, keyTTL int64, accessTTL string, moduleWriter bool) *installationNativeWorld {
	t.Helper()
	return newInstallationNativeWorldLifecycle(t, keyTTL, accessTTL, moduleWriter, moduleWriter)
}

// Ранний аудит жизненного цикла не зависит от необязательной PKI записи модуля.
// Существующие вызывающие сохраняют прежний профиль; RID08 включает раннюю очистку
// и настоящее наблюдение начального ключа без включения W или изменения F0/модели.
func newInstallationNativeWorldLifecycle(t *testing.T, keyTTL int64, accessTTL string, moduleWriter, earlyLifecycle bool) *installationNativeWorld {
	t.Helper()
	return newInstallationNativeWorldAccountCapacity(t, keyTTL, accessTTL, moduleWriter, earlyLifecycle, 0)
}

// Снимок перехода N3 -> N4 требует вместимости для четырёх одновременно принадлежащих
// учётных записей. Этот штатный заявленный предел количества отделён от неизменных
// трёх допусков за настоящий час. Ноль сохраняет каждый прежний профиль стенда;
// фикстура не переписывает строку политики БД или идентичность/носитель.
func newInstallationNativeWorldAccountCapacity(t *testing.T, keyTTL int64, accessTTL string, moduleWriter, earlyLifecycle bool, accountCapacity int64) *installationNativeWorld {
	return newInstallationNativeWorldConfigured(t, keyTTL, accessTTL, moduleWriter, earlyLifecycle, nativeWorldOptions{accountCapacity: accountCapacity})
}

type nativeWorldOptions struct {
	accountCapacity     int64
	settleIssuedKeys    bool
	settleBaseBindings  bool
	boundedPostgres     bool
	operatorOnly        bool
	watchRID11Admission bool
	accessLabelGiven    *nativeAccessLabelGiven
	rid02Diagnostics    bool
	restoreOperator     bool
	srci04SeedRecipient bool
}

func newInstallationNativeWorldConfigured(t *testing.T, keyTTL int64, accessTTL string, moduleWriter, earlyLifecycle bool, options nativeWorldOptions) *installationNativeWorld {
	t.Helper()
	accountCapacity := options.accountCapacity
	protectedBase := options.accessLabelGiven == nil && !options.operatorOnly
	checkStockBase := moduleWriter || protectedBase
	require.True(t, accountCapacity == 0 || accountCapacity == 4, "only the explicit RID08 N4 count profile is permitted")
	// Объявляем согласованный краткоживущий производственный профиль до создания фикстуры PG.
	// Считыватель отзывов остаётся включённым; его штатное окно кеша
	// должно быть положительным и строго короче срока выданного токена.
	overrides := map[string]string{}
	if accountCapacity != 0 {
		overrides["KANAME_OWN_CEILINGS__ACCOUNTS_PER_IDENTITY"] = fmt.Sprint(accountCapacity)
	}
	if options.settleIssuedKeys {
		// RID03 и RID05 успевают получить ключ через штатный API, затем
		// ждут его очистки до начала сравнения полных снимков.
		overrides["KANAME_AUTHN__SAKEY_REDACT_GRACE"] = ridKeyResponseGrace.String()
	}
	if accessTTL != "" {
		ttl, err := time.ParseDuration(accessTTL)
		require.NoError(t, err)
		const revocationWindow = 5 * time.Second
		require.Greater(t, ttl, revocationWindow)
		require.LessOrEqual(t, ttl, tokenpolicy.MaxTokenTTL)
		require.Greater(t, time.Duration(keyTTL)*time.Second, ttl,
			"standing key must permit the declared full token lifetime")
		overrides["KANAME_AUTHN__CLIENT_TOKEN__TOKEN_TTL"] = accessTTL
		overrides["KANAME_AUTHN__PRESENTED_CREDENTIAL__REVOCATION_CACHE_TTL"] = revocationWindow.String()
	}
	requireNativeManifestPremise(t)
	deadline, ok := t.Deadline()
	require.True(t, ok, "bounded Go test deadline required for native lifecycle")
	ctx, cancelLifetime := context.WithDeadline(context.Background(), deadline)
	t.Cleanup(cancelLifetime)
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	evidenceRoot := os.Getenv("KANAME_RID_EVIDENCE")
	require.True(t, filepath.IsAbs(evidenceRoot), "FIXTURE_INCOMPLETE: private absolute RID evidence directory required")
	evidence, err := installruntime.EvidenceDirectory(evidenceRoot, t.Name())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(evidenceRoot, 0700))
	stand := installruntime.PrepareNativeStandWithOptions(t, ctx, root, evidence, moduleWriter,
		installruntime.NativeStandOptions{BoundedPostgres: options.boundedPostgres})
	f := &installationNativeWorld{stand: stand, writerPlan: installruntime.EmptyRegistrationWriterPlan(), settleIssuedKeys: options.settleIssuedKeys}
	if earlyLifecycle && !protectedBase {
		// Регистрируем до любого нативного Start, начальной настройки или выдачи ключа.
		// Замыкание допускает любой частично инициализированный мир и никогда не вызывает Fatal.
		t.Cleanup(func() { f.ridLifecycleCleanup(t) })
	}
	if moduleWriter {
		writerKey, keyErr := os.ReadFile(filepath.Join(evidence, "pki", "registry.key"))
		f.secrets = append(f.secrets, string(writerKey))
		require.NoError(t, keyErr)
	}
	identity, err := json.Marshal(map[string]string{"testIdentity": t.Name()})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(evidence, "test-identity.json"), identity, 0600))
	environment, err := stand.Environment(nil)
	require.NoError(t, err)
	migrator := os.Getenv("KANAME_RID_MIGRATOR")
	if protectedBase {
		f.protectedAuthority = &nativeRIDProtectedAuthority{migrator: migrator, migratorSHA256: publicationNativeDigest(t, migrator)}
	}
	require.NoError(t, stand.RunMigrator(ctx, migrator, environment))
	fixtureDSN := fmt.Sprintf("postgres://kaname:stand@127.0.0.1:%s/kaname?sslmode=require&options=-c%%20search_path%%3Dkaname%%2Cpublic&pool_max_conns=2", stand.PGPort)
	if options.watchRID11Admission {
		fixtureDSN += "&application_name=" + rid11AdmissionFixtureApplication
		f.consumerAdmission = &rid11ConsumerAdmissionWatch{}
	}
	pool, err := coredb.NewPool(ctx, fixtureDSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	// Повторно используем ровно установленные помощники записи Given церемонии, не создавая её
	// внутрипроцессный интерфейс токенов, подписант, модель разрешений или начального администратора.
	w := &ceremonyWorld{t: t, id: "RID-NATIVE-F0", ctx: ctx, pool: pool, logs: &lockedBuffer{}, clientAudiences: []string{"https://kaname.local"}}
	w.requireStorePremise()
	if checkStockBase {
		stock := readRIDStockPremise(t, w)
		writeRIDStockPremise(t, evidence, "after-migrations", stock, nil)
		requireRIDNoDeliveredIdentities(t, stock, 0)
		f.stockCatalog = stock.Catalog
	}
	baseline := readNativeBaseline(t, w)
	require.Len(t, baseline.ServiceAccounts, 2, "stock bootstrap and gateway identities remain")
	require.Len(t, baseline.AdminGrants, 1, "stock bootstrap admin is part of F0")
	require.Contains(t, baseline.ServiceAccounts, "svab91854890de887e6d")
	require.Contains(t, baseline.ServiceAccounts, "sva3e9556e76be67f816")
	requireNativeAuthority(t, w, "service_account", "svab91854890de887e6d", 1)
	requireNativeNoDelivery(t, w)
	var tenantsBefore int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.accounts WHERE id<>$1`, baseline.SystemID).Scan(&tenantsBefore))
	require.Zero(t, tenantsBefore)
	writeNativeBaseline(t, evidence, baseline)
	w.seedPerson()
	w.markPerson()
	w.session = w.seedSession("2")
	w.ic1 = w.seedClient("rid-native-operator", domain.InteractiveClientActive, []string{lineA1R})
	baseline.requirePreserved(t, w, 0, 0)
	require.NotEqual(t, baseline.SystemOwner, string(w.user))
	requireNativeAuthority(t, w, "user", string(w.user), 0)
	requireNativeNoDelivery(t, w)
	var tenantID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, string(w.user)).Scan(&tenantID))
	tenants, system, err := kanamepg.NewInstallationReader(pool).InstallationAccounts(ctx, "", 2)
	require.NoError(t, err)
	require.Equal(t, baseline.SystemID, string(system))
	require.Equal(t, []domain.AccountID{domain.AccountID(tenantID)}, tenants, "actual initial snapshot contains only O's tenant")
	// Аудитория, издатель, полномочия и политика шлюза сохраняют профиль стенда.
	adminsBeforeBase := len(baseline.AdminGrants)
	if options.restoreOperator {
		// Штатное восстановление выполняется владельцем до активации
		// писателей. BootstrapRoot не участвует в получении прав K.
		overrides["KANAME_BOOTSTRAP_ROOT_EMAIL"] = ""
		requireSRCI04RestorationRole(t, w)
		_, err = pool.Exec(ctx, `SELECT kaname.restore_cluster_admin('user', $1)`, string(w.user))
		require.NoError(t, err, "restore K before starting authority writers")
		requireNativeAuthority(t, w, "user", string(w.user), 1)
		baseline.requirePreserved(t, w, 0, 1)
		adminsBeforeBase++
	} else {
		overrides["KANAME_BOOTSTRAP_ROOT_EMAIL"] = w.email
	}
	environment, err = nativeSessionEnvironment(stand, overrides, moduleWriter)
	require.NoError(t, err)
	stand.StartMailbox(t, ctx, environment)
	wire, err := installruntime.NewWire(filepath.Join(evidence, "pki"), "https://localhost:9098", "https://localhost:9096", "https://localhost:9097")
	require.NoError(t, err)
	t.Cleanup(wire.Close)
	session := &installruntime.Session{Binary: os.Getenv("KANAME_RID_BINARY"), BinarySHA256: os.Getenv("KANAME_RID_BINARY_SHA256"),
		Environment: environment, Root: evidence, Probe: wire.ProductionReady}
	f.given, f.session, f.wire = w, session, wire
	f.baseline, f.tenantID = baseline, tenantID
	f.secrets = append(f.secrets, w.ic1.secret, w.session.bearer.CookieValue())
	if options.srci04SeedRecipient {
		require.True(t, options.restoreOperator && f.protectedAuthority != nil, "SRCI-04 restored fixture required")
		t.Log("SRCI04_PUBLIC_PROGRESS base-given")
		// Complete the second person's Given before the initial authority enrollment.
		f.srci04RecipientID = seedSRCI04Recipient(t, f)
	}
	if checkStockBase {
		beforeBase := readRIDStockPremise(t, w)
		f.stockLegacyGroup = append(json.RawMessage{}, beforeBase.LegacyGroup...)
		writeRIDStockPremise(t, evidence, "before-base", beforeBase, nil)
		require.JSONEq(t, string(f.stockCatalog), string(beforeBase.Catalog), "Given must preserve the migration catalog")
		requireRIDNoDeliveredIdentities(t, beforeBase, 0)
		require.Equal(t, adminsBeforeBase, beforeBase.AdminGrants, "admin grants before native serve")
	}
	givenWriters := 0
	if options.accessLabelGiven != nil {
		options.accessLabelGiven.prepare(t, f)
		if options.accessLabelGiven.nested {
			givenWriters = 1
		}
	}
	if f.protectedAuthority != nil {
		f.protectedAuthority.enrollBase(t, f)
	}
	if earlyLifecycle && protectedBase {
		// Stop serve before removing the enrolled LOGINs and their grants.
		t.Cleanup(func() { f.ridLifecycleCleanup(t) })
	}
	if !earlyLifecycle {
		t.Cleanup(func() {
			stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := session.Stop(stop); err != nil {
				t.Errorf("native shutdown: %v", err)
			}
			for _, process := range session.History {
				require.NoError(t, process.CheckSecretAbsence(f.secrets...))
			}
		})
	}
	var base *installruntime.Process
	switch {
	case f.protectedAuthority != nil:
		base, err = f.protectedAuthority.startBase(t, f)
	case options.accessLabelGiven != nil:
		base, err = options.accessLabelGiven.authority.startBase(t, f)
	default:
		base, err = session.StartBase(ctx, f.writerPlan)
	}
	require.NoError(t, err)
	require.NoError(t, base.OwnsListeners(9090, 9091, 9095, 9096, 9097, 9098, 9099, 9100))
	f.base = base
	f.renewOperator(t, ctx)
	authority, cancelAuthority := context.WithTimeout(ctx, 60*time.Second)
	err = wire.AwaitOperatorAdmin(authority, f.operator)
	cancelAuthority()
	require.NoError(t, err, "native listener must observe the operator grant before provisioning C")
	requireNativeAuthority(t, w, "user", string(w.user), 1)
	baseline.requirePreserved(t, w, givenWriters, 1)
	requireNativeNoDelivery(t, w)
	if checkStockBase {
		f.requireRIDBasePremise(t, "base-before-C", 0, givenWriters)
	}
	if options.operatorOnly {
		// The publication scenario uses the operator bootstrapped by native serve.
		return f
	}
	if options.settleBaseBindings {
		// In a fresh world the first sweep starts with the bootstrap and Given owner
		// bindings. Finish it before fixture mutations add new identities or accounts.
		convergence, cancelConvergence := context.WithTimeout(ctx, 30*time.Second)
		defer cancelConvergence()
		requireRIDBindingConvergence(t, convergence, base, "before-fixture")
	}
	if options.accessLabelGiven != nil {
		// The signed writer verifies these structural account inputs before it can
		// provision the standing service account on the native base.
		var owner, parent bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE f.relation='owner' AND f.subject='user:'||a.owner_user_id
				AND f.condition_name='' AND f.condition_params='{}'::jsonb)=1,
			count(*) FILTER (WHERE f.relation='cluster' AND f.subject='cluster:'||$2
				AND f.condition_name='' AND f.condition_params='{}'::jsonb)=1
			FROM ONLY kaname.accounts a LEFT JOIN ONLY kaname.relation_fact f
				ON f.object_type='account' AND f.object_id=a.id
			WHERE a.id=$1`, system, domain.ClusterSingletonID).Scan(&owner, &parent))
		t.Logf("standing creator system-account structural facts: canonical owner=%t, cluster pointer=%t", owner, parent)
	}
	if earlyLifecycle {
		f.creator, err = wire.ProvisionStandingCreatorWithKeyTTL(ctx, f.operator, string(system), filepath.Join(evidence, "standing-creator.json"), keyTTL, func(secret string) { f.secrets = append(f.secrets, secret) })
	} else {
		f.creator, err = wire.ProvisionStandingCreatorWithKeyTTL(ctx, f.operator, string(system), filepath.Join(evidence, "standing-creator.json"), keyTTL)
	}
	if options.rid02Diagnostics && err != nil {
		reportRID02StandingCreatorFailure(t, f, err)
		require.FailNow(t, "RID02 standing creator provisioning failed")
	}
	if options.settleBaseBindings && err != nil {
		stage, kind, code := nativeStandingCreatorFailure(err)
		t.Logf("RID_STANDING_CREATOR stage=%s class=%s code=%d", stage, kind, code)
		require.FailNow(t, "native standing creator provisioning failed")
	}
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT expires_at FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2`, f.creator.KeyID, f.creator.ID).Scan(&f.creator.ExpiresAt))
	f.secrets = append(f.secrets, f.creator.SecretMaterial()...)
	if f.settleIssuedKeys {
		// Первый serve выдаёт ключ C и сам удаляет секрет из Operation до
		// остановки при поставке. Файл для следующего запуска уже сохранён.
		f.awaitIssuedKeyResponseRedaction(t, f.creator)
	}
	credential, err := os.ReadFile(f.creator.CredentialFile)
	require.NoError(t, err)
	f.credentialDigest = sha256.Sum256(credential)
	info, err := os.Stat(f.creator.CredentialFile)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	require.NotEqual(t, string(w.user), f.creator.ID)
	require.NotContains(t, baseline.ServiceAccounts, f.creator.ID)
	require.Equal(t, baseline.SystemID, f.creator.AccountID)
	if protectedBase {
		requireRIDProtectedStandingCredential(t, f, credential)
	}
	requireNativeAuthority(t, w, "service_account", f.creator.ID, 1)
	baseline.requirePreserved(t, w, 1+givenWriters, 2)
	requireNativeNoDelivery(t, w)
	operations := []installruntime.Operation{f.creator.CreateOperation, f.creator.GrantOperation, f.creator.KeyOperation}
	seen := map[string]bool{}
	for _, op := range operations {
		require.NotEmpty(t, op.ID)
		require.False(t, seen[op.ID])
		seen[op.ID] = true
		require.True(t, op.Done)
		require.Nil(t, op.Error)
	}
	if checkStockBase {
		f.requireRIDBasePremise(t, "base-after-C", 1, givenWriters)
	}
	return f
}

func nativeStandingCreatorFailure(err error) (string, string, int) {
	stage := "other"
	cause := err.Error()
	switch {
	case strings.HasPrefix(cause, "standing creator ServiceAccount.Create: "):
		stage = "service-account-create"
	case strings.HasPrefix(cause, "normal gateway GrantAdmin failed: "),
		strings.HasPrefix(cause, "standing creator Cluster.GrantAdmin: "):
		stage = "grant-admin"
	case strings.HasPrefix(cause, "standing creator SAKey.Issue: "):
		stage = "sa-key-issue"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return stage, "deadline", 0
	}
	if errors.Is(err, context.Canceled) {
		return stage, "canceled", 0
	}
	if _, rest, wrapped := strings.Cut(cause, ": "); wrapped && stage != "other" {
		if value, ok := strings.CutPrefix(rest, "ordinary creation API returned HTTP "); ok {
			if code, err := strconv.Atoi(value); err == nil && code >= 100 && code <= 599 {
				return stage, "http", code
			}
		}
		if value, ok := strings.CutPrefix(rest, "normal Operation completed with code "); ok {
			if code, err := strconv.Atoi(value); err == nil && code >= 1 && code <= 16 {
				return stage, "operation", code
			}
		}
	}
	if st, ok := status.FromError(err); ok && stage == "grant-admin" && st.Code() > 0 && st.Code() <= 16 {
		return stage, "grpc", int(st.Code())
	}
	return stage, "other", 0
}

// The collector uses the source of the log record. Keep this function visible
// to testing.T so the marker carries this fixture's filename.
func reportRID02StandingCreatorFailure(t *testing.T, f *installationNativeWorld, provisioningErr error) {
	ctx, cancel := context.WithTimeout(f.given.ctx, 2*time.Second)
	defer cancel()
	guard := "unavailable"
	if active, err := kanamepg.New(f.given.pool, nil).SAKeyIssueAdmissionActive(ctx); err == nil {
		guard = "inactive"
		if active {
			guard = "active"
		}
	}
	stage, httpStatus := "other", 0
	for _, known := range []struct{ prefix, stage string }{
		{"standing creator ServiceAccount.Create: ", "service-account-create"},
		{"standing creator Cluster.GrantAdmin: ", "grant-admin"},
		{"standing creator SAKey.Issue: ", "sa-key-issue"},
	} {
		cause, matches := strings.CutPrefix(provisioningErr.Error(), known.prefix)
		if !matches {
			continue
		}
		stage = known.stage
		if code, ok := strings.CutPrefix(cause, "ordinary creation API returned HTTP "); ok {
			if number, err := strconv.Atoi(code); err == nil && number >= 100 && number <= 599 && strconv.Itoa(number) == code {
				httpStatus = number
			}
		}
		break
	}
	t.Logf("RID02_STANDING_CREATOR stage=%s key_guard=%s http_status=%d", stage, guard, httpStatus)
}

// nativeSessionEnvironment отделяет профиль подготовленного стенда от typed config Session.
// Снимается только собственный точный config pointer; чужой путь или явный override — отказ.
func nativeSessionEnvironment(stand *installruntime.NativeStand, overrides map[string]string, moduleWriter bool) ([]string, error) {
	if !filepath.IsAbs(stand.Evidence) || filepath.Clean(stand.Evidence) != stand.Evidence {
		return nil, fmt.Errorf("Session требует точный абсолютный Evidence подготовленного стенда")
	}
	for name := range overrides {
		if strings.EqualFold(name, "KANAME_CONFIG_PATH") {
			return nil, fmt.Errorf("явный override %s недопустим для Session", name)
		}
	}
	environment, err := stand.Environment(overrides)
	if err != nil {
		return nil, err
	}
	expected := filepath.Join(stand.Evidence, "delivery", "registration-writers.json")
	result := make([]string, 0, len(environment))
	preparedConfig := false
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		if strings.EqualFold(name, "KANAME_CONFIG_PATH") {
			if name != "KANAME_CONFIG_PATH" || value != expected || preparedConfig {
				return nil, fmt.Errorf("неожиданный config pointer подготовленного стенда для Session")
			}
			preparedConfig = true
			continue
		}
		// Прежняя граница F0 для moduleWriter: поставка манифестов остаётся в typed config.
		if moduleWriter && (name == "KANAME_MANIFESTS__DIR" || name == "KANAME_MANIFESTS__REQUIRED") {
			continue
		}
		result = append(result, entry)
	}
	if !preparedConfig {
		return nil, fmt.Errorf("нет собственного config pointer подготовленного стенда для Session")
	}
	return result, nil
}

func (f *installationNativeWorld) renewOperator(t *testing.T, ctx context.Context) {
	t.Helper()
	var err error
	f.operator, err = f.wire.ExchangeOperator(ctx, installruntime.OperatorGiven{UserID: string(f.given.user),
		SessionBearer: f.given.session.bearer.CookieValue(), ClientID: f.given.ic1.rec.ClientID,
		ClientSecret: f.given.ic1.secret, RedirectURI: lineA1R})
	require.NoError(t, err)
	f.secrets = append(f.secrets, f.operator.Bearer())
}

func (f *installationNativeWorld) apply(t *testing.T, input installruntime.DeliveryInput) *installruntime.Process {
	t.Helper()
	return f.applyDelivery(t, input, "")
}

func (f *installationNativeWorld) applyDelivery(t *testing.T, input installruntime.DeliveryInput, manifestDir string) *installruntime.Process {
	t.Helper()
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	require.NoError(t, f.session.Stop(stop))
	cancel()
	require.NoError(t, f.base.CheckSecretAbsence(append(f.creator.SecretMaterial(), f.operator.Bearer(), f.given.ic1.secret, f.given.session.bearer.CookieValue())...))
	var process *installruntime.Process
	var err error
	if manifestDir == "" {
		process, err = f.startInitialDelivery(t, input)
	} else {
		process, err = f.session.StartMountedDelivery(f.given.ctx, input, manifestDir)
	}
	require.NoError(t, err)
	ready, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	require.NoError(t, process.AwaitReady(ready, f.wire.ProductionReady))
	require.NoError(t, process.OwnsListeners(9090, 9091, 9095, 9096, 9097, 9098, 9099, 9100))
	if f.protectedAuthority != nil {
		appName := "rid-protected-base"
		if f.consumerAdmission != nil {
			appName = rid11AdmissionServeApplication
		}
		f.protectedAuthority.requireProcessLogins(t, f, appName)
	}
	require.NoError(t, process.CheckSecretAbsence(append(f.creator.SecretMaterial(), f.operator.Bearer())...))
	f.writerPlan = installruntime.CloneRegistrationWriterPlan(input.RegistrationWriters)
	f.requireRegistrationWriterPlan(t, input.RegistrationWriters)
	rid08Write(t, filepath.Dir(process.StdoutPath), "registration-writer-input", map[string]any{"plan": input.RegistrationWriters, "planSHA256": rid01RedactionHash(input.RegistrationWriters), "fullStartupConfigSHA256": process.ConfigSHA256})
	return process
}

// Этот предикат проверяет только полный нативный путь установки. Последующие
// предикаты RID01 отдельно проверяют полные оси, истечение срока и близнецы отказов.
func ridNativeFirstInstall(t *testing.T) {
	f := newInstallationNativeWorld(t)
	public := rid01NewmanContext(t, f, "clean")
	rid01NewmanPhase(t, public, "CLEAN-BEFORE", nil)
	process := f.apply(t, installruntime.DeliveryInput{RegistrationWriters: f.writerPlan, Manifests: installruntime.NewRIDDeliveryFixture(), CredentialFile: f.creator.CredentialFile})
	results, err := process.Results()
	require.NoError(t, err)
	require.Len(t, results, 1, "actual full serve must publish exactly one structured installation result")
	var result installationResult
	require.NoError(t, json.Unmarshal(results[0], &result))
	require.Equal(t, "delegation", result.Stage)
	require.Equal(t, "OK", result.Code)
	require.Equal(t, 2, result.CompletedPairs)
	f.requireDeliveredPairs(t)
	rid01NewmanPhase(t, public, "CLEAN-INSTALLED", nil)
	credential, err := os.ReadFile(f.creator.CredentialFile)
	require.NoError(t, err)
	require.True(t, f.credentialDigest == sha256.Sum256(credential), "full serve retains the same standing credential")
	// Сохраняем настоящий процесс/состояние для проверок идентичности, доказывая,
	// что церемония O всё ещё работает после перезапуска с полной поставкой.
	f.renewOperator(t, t.Context())
}

// provisionNativeRuntime применяет права штатного развёртывания и проверяет
// минимальный доступ к журналу миграций до старта отдельно запущенной службы.
func provisionNativeRuntime(t *testing.T, f *installationNativeWorld, grantsLog string) *pgx.ConnConfig {
	t.Helper()
	runtimePool := fullStartupRuntimePool(t, f.given.ctx, f.given.pool)
	runtime := runtimePool.Config().ConnConfig
	f.secrets = append(f.secrets, runtime.Password)
	// Воспроизводим права оператора из штатного rollout на том же LOGIN.
	owner := f.given.pool.Config().ConnConfig
	// #nosec G204 -- используется локальный psql и штатный SQL из точного чекаута.
	grant := exec.CommandContext(f.given.ctx, "psql", "-X", "--no-password",
		"--set=runtime_role="+runtime.User, "--set=migration_role="+owner.User,
		"--file="+filepath.Join(f.stand.Root, "deploy", "sql", "authority-runtime-role.sql"))
	grant.Env = []string{
		"PGHOST=" + owner.Host, "PGPORT=" + strconv.Itoa(int(owner.Port)),
		"PGDATABASE=" + owner.Database, "PGUSER=" + owner.User,
		"PGPASSWORD=" + owner.Password, "PGSSLMODE=require",
	}
	grantOut, err := grant.CombinedOutput()
	require.NoError(t, os.WriteFile(grantsLog, grantOut, 0600))
	require.NoError(t, err, "штатная настройка ограниченного LOGIN, см. закрытый журнал стенда")
	require.NoError(t, schemaguard.CheckFromFS(migrations.FS, schemaguard.PgxVersionReader(runtimePool))(f.given.ctx),
		"runtime LOGIN должен читать применённую версию")
	var journalReadAll, journalWrite bool
	require.NoError(t, runtimePool.QueryRow(f.given.ctx, `SELECT
 has_table_privilege(current_user,'goose_db_version','SELECT'),
 has_table_privilege(current_user,'goose_db_version','INSERT,UPDATE,DELETE,TRUNCATE')`).
		Scan(&journalReadAll, &journalWrite))
	require.False(t, journalReadAll)
	require.False(t, journalWrite)
	return runtime
}
