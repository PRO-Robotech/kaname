// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io"
	"testing"
	"testing/fstest"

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
