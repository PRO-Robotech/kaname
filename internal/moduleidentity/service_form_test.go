// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleidentity

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/stretchr/testify/require"
)

func TestDeclaredServiceFormKeepsExactIdentity(t *testing.T) {
	f := ServiceForm("team-{service}-work")
	entries := []string{"apps/team-api-gateway-work=edge", "apps/team-registry-work=module-writer"}
	r, err := f.ParseWithIssuers(entries, nil)
	require.NoError(t, err)
	d := grpcsrv.NewTrustDomain("unit.test")
	for _, tc := range []struct{ san, svc string }{
		{"spiffe://unit.test/ns/apps/sa/team-api-gateway-work", "api-gateway"},
		{"spiffe://unit.test/ns/apps/sa/team-registry-work", "registry"},
		{"spiffe://unit.test/ns/other/sa/team-registry-work", ""},
		{"spiffe://other.test/ns/apps/sa/team-registry-work", ""},
		{"spiffe://unit.test/ns/apps/sa/team-unknown-work", ""},
		{"spiffe://unit.test/ns/apps/sa/team-registry", ""},
	} {
		got, ok := r.FromContext(grpcsrv.WithCertIdentityIn(context.Background(), d, tc.san, true))
		require.Equal(t, tc.svc != "", ok, tc.san)
		require.Equal(t, tc.svc, got.Service)
	}
	for _, raw := range []ServiceForm{"", "{service}", "x-", "a-{service}.{service}", "-{service}", "x-{service}.", "a/{service}", "a-{service}@"} {
		_, err := raw.ParseDeclared(entries, nil)
		require.ErrorContains(t, err, "service-name-form", raw)
	}
	for _, entry := range []string{"apps/team--work=edge", "apps/wrong-registry-work=edge", "apps/team-registry-unknown=edge"} {
		_, err := f.ParseDeclared([]string{entry}, nil)
		require.ErrorContains(t, err, "service-name-form")
	}
	bound, err := f.ParseDeclared([]string{"apps/team-registry-work=module-writer@internal"}, []string{"internal"})
	require.NoError(t, err)
	_, ok := bound.FromContext(grpcsrv.WithCertIdentityIn(context.Background(), d, "spiffe://unit.test/ns/apps/sa/team-registry-work", true))
	require.False(t, ok, "the service pattern never substitutes for the issuer chain")
}
