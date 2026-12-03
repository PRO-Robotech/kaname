// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestInitialFullInstallationCreatorMatchesAuthenticatedIdentity(t *testing.T) {
	initial := &initialFullInstallation{creator: "creator", clientID: "creator-client", keyID: "creator-key"}
	profile := &fullStartupProfile{initialDelivery: initial}

	for _, tc := range []struct {
		name     string
		profile  *fullStartupProfile
		creator  string
		clientID string
		keyID    string
		want     codes.Code
	}{
		{"without-full-profile", nil, initial.creator, initial.clientID, initial.keyID, codes.OK},
		{"full-without-initial-delivery", &fullStartupProfile{}, initial.creator, initial.clientID, initial.keyID, codes.OK},
		{"same-credential", profile, initial.creator, initial.clientID, initial.keyID, codes.OK},
		{"different-creator", profile, "other-creator", initial.clientID, initial.keyID, codes.Unauthenticated},
		{"different-client", profile, initial.creator, "other-client", initial.keyID, codes.Unauthenticated},
		{"different-key", profile, initial.creator, initial.clientID, "other-key", codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: tc.creator})
			credential := installationCredential{ClientID: tc.clientID, KeyID: tc.keyID}
			require.Equal(t, tc.want, status.Code(requireInitialFullInstallationCreator(ctx, tc.profile, credential)))
		})
	}
}
