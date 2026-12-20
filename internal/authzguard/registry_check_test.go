// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

const (
	registryCheckAccount = moduleidentity.AccountPrefix + "zot-a"
	registryCheckPair    = "registries/" + registryCheckAccount
	registryCheckSAN     = "spiffe://" + moduleroster.DomainName + "/ns/registries/sa/" + registryCheckAccount
)

func TestRegistryCheckOnlyDirectAndIssuerBound(t *testing.T) {
	w := newIORIReaders(t)
	ctx := w.ca.PeerContext(t, registryCheckSAN)
	other := w.other.PeerContext(t, registryCheckSAN)
	id, ok := w.roster.FromContext(ctx)
	require.True(t, ok)
	require.Equal(t, "reg_a", id.RegistryID)
	require.Equal(t, moduleidentity.ProfileRegistryCheck, id.Profile)
	require.Equal(t, []string{internalCheckMethod}, ProfileMethods(id.Profile))
	d := moduleroster.Domain()
	require.Error(t, w.roster.RequireForwarders(d, []string{registryCheckSAN}, ownFrontHopSAN))
	require.Error(t, w.roster.RequireForwarders(d, nil, registryCheckSAN))
	for _, prod := range []bool{false, true} {
		p := NewCallerPolicy(prod, GatewayFrontedInternalRPCs()).WithModuleRoster(w.roster).WithOwnFrontHop(ownFrontHopSAN)
		require.NoError(t, p.allow(ctx, internalCheckMethod))
		requireDenied(t, p.allow(other, internalCheckMethod), "registry-check leaf from a different issuer")
		for _, method := range []string{internalRegisterResourceMethod, internalUnregisterResourceMethod, internalCheckRegistrationMethod, authorizeCheckFullMethod, authorizeBatchCheckFullMethod, internalSubscribeMethod} {
			requireDenied(t, p.allow(ctx, method), method)
		}
		public := NewPublicCallerPolicy(prod, PublicPeerCallableRPCs(), nil, nil).WithModuleRoster(w.roster)
		requireDenied(t, public.allow(ctx, publicProjectGetMethod), "public RPC")
		require.False(t, InternalFrontAdmission(prod, w.roster, d)(w.ca.ConnectionState(t, registryCheckSAN)))
		p.sanRestricted = map[string]struct{}{internalCheckMethod: {}, internalRegisterResourceMethod: {}}
		p.sanAllow = map[string]map[string]struct{}{internalRegisterResourceMethod: {registryCheckSAN: {}}}
		requireDenied(t, p.allow(ctx, internalCheckMethod), "additional SAN ceiling")
		requireDenied(t, p.allow(ctx, internalRegisterResourceMethod), "explicit list cannot widen profile")
	}
}

func TestRegistryCheckRequiresOneInstallationBinding(t *testing.T) {
	ca := moduleroster.NewCA(t, "registry")
	issuers := moduleidentity.IssuerSet{"registry": {ca.Cert()}}
	for _, value := range []string{"registry-check", "registry-check@registry", "registry-check:@registry",
		"registry-check:reg_a", "registry-check:reg_a:reg_b@registry", "registry-check:*@registry", "data-plane:reg_a@registry",
		"registry-check:reg_a@missing", "registry-check:reg_a/app@registry", "registry-check:reg_a#parent@registry"} {
		_, err := moduleidentity.ParseWithIssuers([]string{registryCheckPair + "=" + value}, issuers)
		require.Error(t, err, value)
	}
	_, err := moduleidentity.ParseWithIssuers([]string{registryCheckPair + "=registry-check:reg_a@registry", registryCheckPair + "=registry-check:reg_b@registry"}, issuers)
	require.Error(t, err)
	roster, err := moduleidentity.ServiceForm("edge-{service}").ParseWithIssuers([]string{"z/edge-proxy-2=registry-check:reg_b@registry"}, issuers)
	require.NoError(t, err)
	id, ok := roster.FromContext(ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/z/sa/edge-proxy-2"))
	require.True(t, ok)
	require.Equal(t, "reg_b", id.RegistryID)
}
