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
	listingPair = "catalog/" + moduleidentity.AccountPrefix + "vpc"
	listingSAN  = "spiffe://" + moduleroster.DomainName + "/ns/catalog/sa/" + moduleidentity.AccountPrefix + "vpc"
)

func TestModuleRegistrationListRequiresDirectWriter(t *testing.T) {
	w := newIORIReaders(t)
	writer := w.ca.PeerContext(t, listingSAN)
	for _, prod := range []bool{false, true} {
		p := NewCallerPolicy(prod, GatewayFrontedInternalRPCs()).WithModuleRoster(w.roster).WithOwnFrontHop(ownFrontHopSAN)
		require.NoError(t, p.allow(writer, internalListRegistrationsMethod))
		require.NoError(t, p.allow(w.ca.PeerContext(t, ioriWriterSAN), internalListRegistrationsMethod))
		for _, san := range []string{ioriRegistrationSAN, ioriCheckSAN, registryCheckSAN, ownFrontHopSAN, rosterDataPlaneSAN, rosterGatewaySAN, moduleroster.DeclaredVPC} {
			requireDenied(t, p.allow(w.ca.PeerContext(t, san), internalListRegistrationsMethod), san)
		}
		requireDenied(t, p.allow(w.other.PeerContext(t, listingSAN), internalListRegistrationsMethod), "different issuer")
		public := NewPublicCallerPolicy(prod, PublicPeerCallableRPCs(), nil, nil).WithModuleRoster(w.roster)
		requireDenied(t, public.allow(writer, internalListRegistrationsMethod), "public RPC")
	}
}
