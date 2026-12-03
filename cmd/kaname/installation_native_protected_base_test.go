// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const ridNativeExecutorDSNEnv = "KANAME_RID_AUTHORITY_EXECUTOR_DSN"

type nativeRIDProtectedAuthority struct {
	nativeAccessLabelAuthority
	migrator, migratorSHA256 string
	ownerDSN, executorDSN    string
	ownerCommandSequence     int
	moduleSeedExecutor       kanamepg.ModuleSeedApprovalTarget
	fullDelivery             bool
	activeFullModel          *preparedModel
}

func (a *nativeRIDProtectedAuthority) enrollBase(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	ctx, owner := f.given.ctx, f.given.pool
	// The Given includes O's account. Its derived structural relations are part
	// of that account's normal shape, before signed commands own these writes.
	seedNativeAccessLabelAccountFacts(t, f)
	requireRIDStockSystemAccountFacts(t, f)

	a.runtime = provisionNativeRuntime(t, f, filepath.Join(f.session.Root, "rid-runtime-grants.log"))
	a.executor = a.runtime.Copy()
	a.executor.User, a.executor.Password = fullStartupRestrictedLogin(t, ctx, owner)
	f.secrets = append(f.secrets, a.executor.Password)
	a.ownerDSN = owner.Config().ConnString()
	executorURL, err := url.Parse(a.ownerDSN)
	require.True(t, err == nil, "migration owner connection must use the fixture URL")
	executorURL.User = url.UserPassword(a.executor.User, a.executor.Password)
	a.executorDSN = executorURL.String()

	a.runOwner(t, f, "stage", "--image-only")
	a.runOwner(t, f, "activate", "--image-only")
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, a.runtime.User, a.executor.User)
	require.NoError(t, err, "bind the independent runtime and executor LOGINs")
	// These three existing owner operations have no migrator subcommand.
	// Their installers consume one owner drain in the same transaction.
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, a.runtime.User, a.executor.User)
		return err
	}), "enroll stock Binding, Group and Account.Create commands")

	args := a.enrollmentArgs("--gen1", "--image-only")
	a.runOwner(t, f, "enroll-project-create-gen1", args...)
	bootstrapPin := nativeAccessLabelBootstrapPin(t, f.session.Environment)
	a.runOwner(t, f, "enroll-service-account-writers", append(args, "--bootstrap-pem-sha256", bootstrapPin)...)
	moduleEnrollment := a.runOwner(t, f, "enroll-module-seed", args...)
	approval := a.runOwner(t, f, "stage-module-seed", "--gen1", "--image-only")
	requireRIDStockSeedApproval(t, moduleEnrollment, approval)
	a.requireBaseLogins(t, f)
}

func (a *nativeRIDProtectedAuthority) enrollmentArgs(selectors ...string) []string {
	return append([]string{
		"--runtime-role", a.runtime.User, "--executor-role", a.executor.User,
		"--executor-dsn-from-env", ridNativeExecutorDSNEnv,
	}, selectors...)
}

func (a *nativeRIDProtectedAuthority) runOwner(t *testing.T, f *installationNativeWorld, action string, args ...string) []byte {
	t.Helper()
	require.True(t, filepath.IsAbs(a.migrator), "absolute migrator artifact required")
	require.Equal(t, a.migratorSHA256, publicationNativeDigest(t, a.migrator), "authority commands use the stock migration artifact")
	a.ownerCommandSequence++
	stem := filepath.Join(f.session.Root, fmt.Sprintf("rid-owner-%02d-%s", a.ownerCommandSequence, action))
	stdout, stderr := stem+".stdout", stem+".stderr"
	out, err := os.OpenFile(stdout, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer out.Close()
	diagnostic, err := os.OpenFile(stderr, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer diagnostic.Close()
	// #nosec G204 -- fixed absolute artifact and explicit authority-bundle arguments, without a shell.
	cmd := exec.CommandContext(f.given.ctx, a.migrator, append([]string{"authority-bundle", action}, args...)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = f.session.Root, out, diagnostic
	cmd.Env = []string{
		"KANAME_CONFIG_PATH=" + filepath.Join(f.session.Root, "migrator.yaml"),
		"MIGRATOR_DSN=" + a.ownerDSN,
		ridNativeExecutorDSNEnv + "=" + a.executorDSN,
	}
	err = cmd.Run()
	secrets := append([]string{a.ownerDSN, a.executorDSN}, f.secrets...)
	rid02CheckStreams(t, []string{stdout, stderr}, secrets)
	require.NoError(t, err, "migration owner %s failed; see private output", action)
	raw, err := os.ReadFile(stdout)
	require.NoError(t, err)
	return raw
}

func requireRIDSeedEnrollment(t *testing.T, raw []byte, profile string) grantcoverage.Identity {
	t.Helper()
	var enrolled struct {
		Action, Profile string
		Identity        grantcoverage.Identity
	}
	require.NoError(t, json.Unmarshal(raw, &enrolled))
	require.Equal(t, "enroll-module-seed", enrolled.Action)
	require.Equal(t, profile, enrolled.Profile)
	require.NotEmpty(t, enrolled.Identity.ModelID)
	require.NotEmpty(t, enrolled.Identity.CatalogID)
	require.NotEmpty(t, enrolled.Identity.ProjectorVersion)
	return enrolled.Identity
}

func requireRIDStockSeedApproval(t *testing.T, enrollment, approval []byte) {
	t.Helper()
	identity := requireRIDSeedEnrollment(t, enrollment, "gen1")
	var staged struct {
		Action, Status, Module, Selection string
		Identity                          grantcoverage.Identity
		ApprovalID                        string `json:"approval_id"`
		RawDigest                         string `json:"raw_digest"`
		WriterContract                    int    `json:"writer_contract"`
	}
	require.NoError(t, json.Unmarshal(approval, &staged))
	require.Equal(t, "stage-module-seed", staged.Action)
	require.Equal(t, "staged", staged.Status)
	require.Equal(t, "iam", staged.Module)
	require.Equal(t, string(kanamepg.ModuleSeedImageOwn), staged.Selection)
	require.NotEmpty(t, staged.ApprovalID)
	require.Equal(t, 1, staged.WriterContract)
	require.Equal(t, identity, staged.Identity)
	require.Equal(t, fmt.Sprintf("sha256:%x", sha256.Sum256(servicemanifest.Raw())), staged.RawDigest)
}

func (a *nativeRIDProtectedAuthority) requireBaseLogins(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	ctx := f.given.ctx
	owner := f.given.pool.Config().ConnConfig.User
	require.NotEqual(t, a.runtime.User, a.executor.User)
	for _, role := range []*pgx.ConnConfig{a.runtime, a.executor} {
		pool := nativeAccessLabelLoginPool(t, f, role)
		defer pool.Close()
		var login string
		require.NoError(t, pool.QueryRow(ctx, `SELECT session_user::text WHERE current_user=session_user`).Scan(&login))
		require.Equal(t, role.User, login)
		require.NotEqual(t, owner, login)
		require.NoError(t, kanamepg.New(pool, nil).ValidateAuthorityRuntime(ctx))
	}
}

func requireRIDStockSystemAccountFacts(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	var owner, parent bool
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
		count(*) FILTER (WHERE f.relation='owner' AND f.subject='user:'||a.owner_user_id
			AND f.condition_name='' AND f.condition_params='{}'::jsonb)=1,
		count(*) FILTER (WHERE f.relation='cluster' AND f.subject='cluster:'||$2
			AND f.condition_name='' AND f.condition_params='{}'::jsonb)=1
		FROM ONLY kaname.accounts a LEFT JOIN ONLY kaname.relation_fact f
			ON f.object_type='account' AND f.object_id=a.id
		WHERE a.id=$1`, f.baseline.SystemID, domain.ClusterSingletonID).Scan(&owner, &parent))
	require.True(t, owner, "stock system account has the canonical owner fact")
	require.True(t, parent, "stock system account has the canonical cluster pointer")
}

func (a *nativeRIDProtectedAuthority) startBase(t *testing.T, f *installationNativeWorld) (*installruntime.Process, error) {
	t.Helper()
	const appName = "rid-protected-base"
	f.session.Environment = a.gen1Environment(f.session.Environment, appName)
	process, err := f.session.StartBase(f.given.ctx, f.writerPlan)
	if err == nil {
		a.requireProcessLogins(t, f, appName)
	}
	return process, err
}

// promoteStockFull keeps the image-only catalog and the enrolled LOGINs.
// The ordinary Account.Delete writer requires this profile.
func (a *nativeRIDProtectedAuthority) promoteStockFull(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)

	stock, err := prepareComposedModel(quietLogger(), nil)
	require.NoError(t, err)
	own, err := servicemanifest.Load()
	require.NoError(t, err)
	a.runOwner(t, f, "close")
	for _, action := range []string{"stage-full", "activate-full", "verify-full"} {
		a.runOwner(t, f, action, "--image-only")
	}
	args := []string{"--full", "--image-only"}
	enrollment := a.runOwner(t, f, "enroll-module-seed", a.enrollmentArgs(args...)...)
	target := kanamepg.ModuleSeedApprovalTarget{
		WriterContract: 2,
		Identity:       requireRIDSeedEnrollment(t, enrollment, "full"),
	}
	approval := a.runOwner(t, f, "stage-module-seed", args...)
	requireRIDDeliveredSeedApprovals(t, target, approval, []manifest.DeliveredDocument{{Manifest: own, Bytes: servicemanifest.Raw()}})
	a.moduleSeedExecutor = target
	a.activeFullModel = &stock
	a.fullDelivery = true

	f.session.Environment = nativeAccessLabelEnvironment(f.session.Environment, map[string]string{
		"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS": "true",
	})
	process, err := f.session.StartBase(f.given.ctx, f.writerPlan)
	require.NoError(t, err)
	require.NoError(t, process.OwnsListeners(installruntime.DefaultNativePorts().All()...))
	a.requireProcessLogins(t, f, "rid-protected-base")
	f.base = process
	f.requireRIDBasePremise(t, "stock-full-before-delete", 1, 0)
	f.requireSameCredential(t)
	f.renewOperator(t, f.given.ctx)
	require.Equal(t, string(f.given.user), f.operator.UserID())
	requireNativeAuthority(t, f.given, "user", string(f.given.user), 1)
	requireNativeAuthority(t, f.given, "service_account", f.creator.ID, 1)
}

func requireRIDProtectedStandingCredential(t *testing.T, f *installationNativeWorld, credential []byte) {
	t.Helper()
	var file struct {
		ClientID      string `json:"clientId"`
		KeyID         string `json:"keyId"`
		PrivateKeyPEM string `json:"privateKeyPem"`
	}
	require.NoError(t, json.Unmarshal(credential, &file))
	require.Equal(t, f.creator.ClientID, file.ClientID)
	require.Equal(t, f.creator.KeyID, file.KeyID)
	require.Equal(t, file.ClientID, file.KeyID, "normal ES256 assertion identifies the issued key row")
	var publicPEM string
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT k.public_key_pem
		FROM kaname.service_account_oauth_clients k JOIN kaname.service_accounts s ON s.id=k.sva_id
		WHERE k.id=$1 AND s.id=$2 AND s.enabled AND k.expires_at>statement_timestamp()
		AND k.credential_kind='KEYPAIR' AND k.key_algorithm='ES256'`, file.KeyID, f.creator.ID).Scan(&publicPEM),
		"standing credential is live on the exact service account")
	private, err := jwt.ParseECPrivateKeyFromPEM([]byte(file.PrivateKeyPEM))
	require.NoError(t, err)
	public, err := jwt.ParseECPublicKeyFromPEM([]byte(publicPEM))
	require.NoError(t, err)
	require.True(t, private.PublicKey.Equal(public), "saved standing key matches the public key committed by SAKey.Issue")
}
