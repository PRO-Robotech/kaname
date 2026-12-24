// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"testing"
	"testing/fstest"

	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	"github.com/stretchr/testify/require"
)

func TestAuthorityBundleCommandRequiresExplicitActionAndDelivery(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"authority-bundle"}, migratorcli.ErrNoCommand.Error()},
		{[]string{"authority-bundle", "unexpected"}, "unexpected"},
		{[]string{"authority-bundle", "bootstrap"}, "ровно один источник"},
		{[]string{"authority-bundle", "bootstrap", "--image-only", "--manifest-dir", "somewhere", "--runtime-role", "runtime"}, "ровно один источник"},
		{[]string{"authority-bundle", "bootstrap", "--image-only"}, "--runtime-role"},
		{[]string{"authority-bundle", "bootstrap", "--image-only", "--runtime-role", "  "}, "--runtime-role"},
		{[]string{"authority-bundle", "bootstrap", "--image-only", "--runtime-role", "runtime", "extra"}, "extra"},
		{[]string{"authority-bundle", "stage", "--image-only", "--runtime-role", "runtime"}, "runtime-role"},
		{[]string{"authority-bundle", "stage"}, "ровно один источник"},
		{[]string{"authority-bundle", "activate"}, "ровно один источник"},
		{[]string{"authority-bundle", "verify"}, "ровно один источник"},
		{[]string{"authority-bundle", "stage", "--image-only", "--manifest-dir", "somewhere"}, "ровно один источник"},
		{[]string{"authority-bundle", "stage", "--image-only", "extra"}, "extra"},
		{[]string{"authority-bundle", "close", "--image-only"}, "image-only"},
		{[]string{"authority-bundle", "stage", "--publication"}, "publication"},
		{[]string{"authority-bundle", "stage-full", "--publication", "--image-only"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-credential-writers"}, "ровно один профиль"},
		{[]string{"authority-bundle", "enroll-credential-writers", "--gen1"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-credential-writers", "--gen1", "--publication"}, "--publication требует --full"},
		{[]string{"authority-bundle", "enroll-credential-writers", "--full", "--image-only", "--expected-revision", "2"}, "--expected-revision"},
		{[]string{"authority-bundle", "enroll-credential-writers", "--full", "--image-only", "--runtime-role", "runtime", "--executor-role", "runtime"}, "разные существующие LOGIN"},
		{[]string{"authority-bundle", "enroll-credential-writers", "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", serviceAccountWriterEnrollmentAction, "--full", "--publication", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN", "--bootstrap-pem-sha256=invalid"}, "--bootstrap-pem-sha256 принимает"},
		{[]string{"authority-bundle", "enroll-project-create-gen1"}, "укажите профиль --gen1"},
		{[]string{"authority-bundle", "enroll-project-create-gen1", "--full", "--image-only"}, "unknown flag: --full"},
		{[]string{"authority-bundle", "enroll-project-create-gen1", "--gen1", "--publication"}, "unknown flag: --publication"},
		{[]string{"authority-bundle", "enroll-project-create-gen1", "--gen1"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-role-gen1"}, "укажите профиль --gen1"},
		{[]string{"authority-bundle", "enroll-role-gen1", "--full", "--image-only"}, "unknown flag: --full"},
		{[]string{"authority-bundle", "enroll-role-gen1", "--gen1"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-role-gen1", "--gen1", "--publication"}, "unknown flag: --publication"},
		{[]string{"authority-bundle", "enroll-role-gen1", "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", "enroll-user-unblock"}, "ровно один профиль"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--gen1"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--gen1", "--full", "--image-only"}, "ровно один профиль"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--gen1", "--publication"}, "--publication требует --full"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full", "--image-only", "--publication"}, "ровно один источник"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full", "--image-only", "--expected-revision", "2"}, "--expected-revision"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full", "--publication", "--expected-digest", "wrong"}, "--expected-digest"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", "enroll-user-unblock", "--full", "--publication", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction}, "ровно один профиль"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--gen1", "--full", "--image-only"}, "ровно один профиль"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--gen1", "--publication"}, "--publication требует --full"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--full", "--publication", "--expected-digest", "wrong"}, "--expected-digest"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--full", "--image-only", "--expected-revision", "2"}, "--expected-revision"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "runtime"}, "разные существующие LOGIN"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--full", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", membershipAccessEnrollmentAction, "--full", "--publication", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", "stage-module-seed"}, "ровно один профиль"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--full", "--image-only"}, "ровно один профиль"},
		{[]string{"authority-bundle", "stage-module-seed", "--full", "--publication"}, "ровно один источник"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only", "--manifest-dir", "somewhere"}, "ровно один источник"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only", "--publication"}, "--publication требует --full"},
		{[]string{"authority-bundle", "stage-module-seed", "--full", "--image-only", "--expected-revision", "2"}, "--expected-revision"},
		{[]string{"authority-bundle", "stage-module-seed", "--full", "--image-only", "--publication", "--expected-digest", "wrong"}, "--expected-digest"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "executor-dsn-from-env"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only", "--runtime-role", "runtime"}, "runtime-role"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only", "extra"}, "extra"},
		{[]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "stage-module-seed", "--full", "--manifest-dir", "somewhere", "--publication"}, "bogus"},
		{[]string{"authority-bundle", "enroll-module-seed"}, "ровно один профиль"},
		{[]string{"authority-bundle", "enroll-module-seed", "--gen1", "--publication"}, "--publication требует --full"},
		{[]string{"authority-bundle", "enroll-module-seed", "--full", "--image-only", "--runtime-role", "runtime", "--executor-role", "runtime"}, "разные существующие LOGIN"},
		{[]string{"authority-bundle", "enroll-module-seed", "--gen1", "--image-only", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "EXECUTOR_DSN"}, "bogus"},
		{[]string{"authority-bundle", "bootstrap-publication"}, "ровно один источник"},
		{[]string{"authority-bundle", "bootstrap-publication", "--image-only", "--manifest-dir", "somewhere"}, "ровно один источник"},
		{[]string{"authority-bundle", "follow-publications", "--interval", "0s"}, "должен быть положительным"},
		{[]string{"authority-bundle", "add-access-label", "--project="}, "пустой идентификатор проекта"},
		{[]string{"authority-bundle", "add-access-label", "--cluster", "--account", "acc_test"}, "none of the others can be"},
		{[]string{"authority-bundle", "add-access-label", "--cluster", "--project", "prj_test"}, "none of the others can be"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--image-only"}, "required flag"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2"}, "ровно один источник"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only", "--manifest-dir", "somewhere"}, "ровно один источник"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only", "--publication"}, "ровно один источник"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--manifest-dir", "somewhere", "--publication"}, "ровно один источник"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only", "--project="}, "пустой идентификатор проекта"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--staged", "--publication"}, "--staged требует"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--staged", "--image-only", "--project", "prj_test"}, "определения iam.user и iam.project на уровне аккаунта"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--image-only", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2"}, "--recipient"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--recipient", "usr_test", "--image-only", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2"}, "--recipient требует --cluster"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--project", "prj_test", "--recipient", "usr_test", "--image-only", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2"}, "none of the others can be"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--staged", "--recipient", "usr_test", "--publication", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2"}, "--staged требует"},
		// Законные формы доходят до настоящего DSN resolver; bogus гарантирует,
		// что тест не открывает соединение даже при регрессии dispatch.
		{[]string{"authority-bundle", "bootstrap", "--image-only", "--runtime-role", "runtime"}, "bogus"},
		{[]string{"authority-bundle", "stage", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "activate", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "verify", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "close"}, "bogus"},
		{[]string{"authority-bundle", "bootstrap-publication", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "add-access-label", "--account", "acc_test", "--module", "vpc", "--resource", "network", "--key", "team", "--value", "blue", "--value", "green"}, "bogus"},
		{[]string{"authority-bundle", "add-access-label", "--cluster", "--module", "iam", "--resource", "account", "--key", "class", "--value", "managed"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--publication"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--account", "acc_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--staged", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--recipient", "usr_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--recipient", "usr_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--publication"}, "bogus"},
		{[]string{"authority-bundle", "issue-initial-access-label-apply", "--cluster", "--staged", "--recipient", "usr_test", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "2", "--image-only"}, "bogus"},
	} {
		t.Run(testNameArgs(tc.args), func(t *testing.T) {
			command := newRootCmd(fstest.MapFS{})
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs(append([]string{"--dialect", "bogus"}, tc.args...))
			require.ErrorContains(t, command.Execute(), tc.want)
		})
	}
}
func TestStageModuleSeedRequiresExplicitOwnerDSN(t *testing.T) {
	t.Setenv(migratorcli.EnvDSN, "")
	t.Setenv(migratorcli.LegacyEnvDSN, "")
	t.Setenv("KANAME_CONFIG_PATH", t.TempDir())
	t.Setenv("KANAME_REPOSITORY__POSTGRES__URL", "postgres://runtime@example.invalid/kaname")

	command := newRootCmd(fstest.MapFS{})
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"authority-bundle", "stage-module-seed", "--gen1", "--image-only"})
	require.ErrorContains(t, command.Execute(), "dsn unset")
}

func testNameArgs(args []string) string {
	out := ""
	for _, arg := range args {
		out += arg + "_"
	}
	return out
}

func TestAuthorityDeliveredBundleUsesAdmissionAndRealCatalogParity(t *testing.T) {
	ctx := context.Background()
	source, report, err := modelcompose.Compose(authzmodel.DSL, nil)
	require.NoError(t, err)
	rows := catalog.Halves{Live: seed.LiteralRows()}
	bundle, pins, err := authorityDeliveredBundle(ctx, source, report.KeyTerms, nil, rows)
	require.NoError(t, err)
	require.Empty(t, pins)
	require.NoError(t, bundle.Validate())
	require.Equal(t, granteffect.ProjectorVersion, bundle.Identity().ProjectorVersion)
	invalid, _, err := authorityDeliveredBundle(ctx, "model invalid", nil, nil, rows)
	require.Error(t, err)
	require.Nil(t, invalid)
	missing := catalog.Halves{Live: seed.LiteralRows()}
	require.NotEmpty(t, missing.Live.Verbs)
	missing.Live.Verbs = missing.Live.Verbs[1:]
	invalid, _, err = authorityDeliveredBundle(ctx, source, report.KeyTerms, nil, missing)
	require.Error(t, err)
	require.Nil(t, invalid, "потерянная actual строка не превращается в новую норму")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	invalid, _, err = authorityDeliveredBundle(canceled, source, report.KeyTerms, nil, rows)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, invalid)
}
