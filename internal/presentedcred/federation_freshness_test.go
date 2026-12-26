// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func TestPresentedCred_R4InvalidationAndExpClamp(t *testing.T) {
	s := newStand(t, withCacheTTL(30*time.Second))
	s.revs.families = map[string]bool{}

	m := goodMint(s.key, s.now)
	m.subject = "sva_r4_01"
	m.expiry = s.now.Add(10 * time.Second)
	m.claims = map[string]any{
		domain.ClaimPrincipalType:           "service_account",
		domain.ClaimPrincipalID:             "sva_r4_01",
		domain.ClaimPrincipalDisplay:        "sa-r4",
		domain.ClaimSAKeyID:                 "soc_r4_01",
		domain.ClaimAccountID:               "acc_r4_01",
		domain.ClaimFederationMode:          workloadfed.ModeR4ProviderRef,
		domain.ClaimFederationProviderID:    "wip_r4_01",
		domain.ClaimFederationPolicyVersion: 1,
		domain.ClaimFederationSourceKeyID:   "wik_r4_01",
	}
	raw := m.sign(t)

	invoke := func() error {
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(presentedcred.MetadataKey, "Bearer "+raw))
		_, err := s.reader.UnaryOver(nil)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1.ProjectService/List"},
			func(context.Context, any) (any, error) { return nil, nil })
		return err
	}

	// Initial call succeeds; service_account tokens always re-verify live state
	// without relying on a stale positive cache entry (kaname#906 + R4 E03).
	require.NoError(t, invoke())
	askedBefore := s.revs.askedTimes()
	require.NoError(t, invoke())
	require.Greater(t, s.revs.askedTimes(), askedBefore)

	// Revoking the R4 chain takes effect immediately on the very next call.
	askedBefore = s.revs.askedTimes()
	s.revs.revokeFamily("fed:soc_r4_01")
	s.reader.InvalidateAll()

	err := invoke()
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Greater(t, s.revs.askedTimes(), askedBefore)
}
