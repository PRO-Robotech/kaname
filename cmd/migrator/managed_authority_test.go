// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/stretchr/testify/require"
)

func TestManagedAuthorityCommandRejectsMisplacedHandoff(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		both bool
		want error
	}{
		{"up", []string{"up"}, false, errManagedAuthorityCommand},
		{"down", []string{"down"}, false, errManagedAuthorityCommand},
		{"unsupported authority action", []string{"authority-bundle", "close"}, false, errManagedAuthorityCommand},
		{"invalid authority handoff", []string{"authority-bundle", "verify", "--image-only"}, false, errManagedAuthorityTicket},
		{"both handoffs", []string{"authority-bundle", "verify", "--image-only"}, true, errManagedUpCommand},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(managedAuthorityEnv, "invalid-authority-handoff")
			if test.both {
				t.Setenv(managedUpEnv, "invalid-up-handoff")
			}
			cmd := newRootCmd(fstest.MapFS{})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(test.args)
			require.ErrorIs(t, cmd.Execute(), test.want)
		})
	}
}

func TestManagedAuthorityInitializationProfiles(t *testing.T) {
	up := marshalManagedUpTicket(t, managedUpTicket{
		ParentPID: 123, Challenge: 9876543210, Reserved: true,
		DatabaseOID: 12, RoleOID: 34, PostmasterMicros: 123456789,
		Host: "127.0.0.1", Port: 5432, Ledger: strings.Repeat("a", 64), Binding: strings.Repeat("b", 64),
	})
	const names = `"owner":"owner","runtime":{"name":"runtime","oid":35},"executor":{"name":"executor","oid":36}`
	gen1 := `{"up":` + up + "," + names + "}"
	full := gen1[:len(gen1)-1] + `,"authorityMode":"FULL"}`
	for _, extra := range []string{
		`"authorityMode":""`, `"authorityMode":"Gen1"`, `"authorityMode":"full"`, `"authorityMode":null`,
		`"AuthorityMode":"FULL"`, `"authorityMode":"FULL","authorityMode":"FULL"`, `"authorityMode":true`,
		`"runtime":{"name":"runtime","oid":35}`,
	} {
		_, err := parseManagedAuthorityTicket(gen1[:len(gen1)-1] + "," + extra + "}")
		require.ErrorIs(t, err, errManagedAuthorityTicket)
	}
	_, err := parseManagedAuthorityTicket(strings.Replace(full, `"oid":35`, `"oid":35,"oid":35`, 1))
	require.ErrorIs(t, err, errManagedAuthorityTicket)

	for _, test := range []struct {
		raw, args string
		want      error
	}{
		{gen1, "bootstrap --runtime-role runtime", nil},
		{gen1, "activate", nil},
		{gen1, "verify", nil},
		{gen1, "stage-full", errManagedAuthorityCommand},
		{gen1, "activate-full", errManagedAuthorityCommand},
		{gen1, "verify-full", errManagedAuthorityCommand},
		{gen1, "stage-module-seed --full", errManagedAuthorityCommand},
		{full, "bootstrap --runtime-role runtime", nil},
		{full, "bootstrap --runtime-role owner", errManagedAuthorityTarget},
		{full, "stage-full", nil},
		{full, "activate-full", nil},
		{full, "verify-full", nil},
		{full, "stage-module-seed --full", nil},
		{full, "stage-module-seed --gen1 --full", errManagedAuthorityCommand},
		{full, "stage-module-seed --gen1", errManagedAuthorityCommand},
		{full, "stage-module-seed", errManagedAuthorityCommand},
		{full, "activate", errManagedAuthorityCommand},
		{full, "verify", errManagedAuthorityCommand},
		{full, "enroll-role-gen1 --gen1", errManagedAuthorityCommand},
		{full, "enroll-project-create-gen1 --gen1", errManagedAuthorityCommand},
		{full, "enroll-credential-writers --full --runtime-role runtime --executor-role owner", errManagedAuthorityTarget},
	} {
		require.ErrorIs(t, checkManagedProfile(t, test.raw, test.args, test.raw == full), test.want, test.args)
	}
	for _, action := range []string{"enroll-credential-writers", "enroll-user-unblock", "enroll-service-account-writers", "enroll-module-seed"} {
		args := action + " --runtime-role runtime --executor-role executor "
		require.NoError(t, checkManagedProfile(t, gen1, args+"--gen1", false))
		require.NoError(t, checkManagedProfile(t, full, args+"--full", true))
		require.ErrorIs(t, checkManagedProfile(t, gen1, args+"--full", false), errManagedAuthorityCommand)
		require.ErrorIs(t, checkManagedProfile(t, full, args+"--gen1", true), errManagedAuthorityCommand)
	}
}

// Stop at command selection. No DSN is supplied to this unit test.
func checkManagedProfile(t *testing.T, raw, args string, full bool) error {
	t.Helper()
	t.Setenv(managedAuthorityEnv, raw)
	root := newRootCmd(fstest.MapFS{})
	cmd, flags, err := root.Find(append([]string{"authority-bundle"}, strings.Fields(args)...))
	require.NoError(t, err)
	require.NoError(t, cmd.ParseFlags(append(flags, "--image-only")))
	cmd.SetContext(t.Context())
	if err := managedAuthorityPreRun(cmd.Parent(), cmd, nil); err != nil {
		return err
	}
	require.Equal(t, full, initializationtx.FullInitialization(cmd.Context()))
	return nil
}
