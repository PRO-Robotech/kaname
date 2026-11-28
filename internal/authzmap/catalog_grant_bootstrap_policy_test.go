// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmap_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/authz/catalogderive"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/bootstrap_token"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const catalogBootstrapMintMethod = iamv1.InternalBootstrapTokenService_MintBootstrapToken_FullMethodName

var catalogBootstrapMintCoordinate = catalogGrantVerb{"iam", "bootstrapToken", "internalmintbootstraptoken"}

func isCatalogBootstrapMintDeclaration(d catalogGrantDeclaration) bool {
	return d.fullMethod == catalogBootstrapMintMethod || d.coordinate == catalogBootstrapMintCoordinate
}

func validCatalogBootstrapMintCheck(d catalogGrantDeclaration) bool {
	if d.fullMethod != catalogBootstrapMintMethod || d.coordinate != catalogBootstrapMintCoordinate ||
		!d.requiresCheck || d.effect != grantpolicy.ChangesHolders ||
		d.direction == grantpolicy.WithdrawsAccess || d.withdrawalAuthority != grantpolicy.NoWithdrawalAuthority ||
		d.dispatchReason != "INTERNAL_LISTENER" || d.contract.Annotations.Permission != catalogderive.ExemptPermission ||
		!validCatalogGrantCheckRoute(d) {
		return false
	}
	for _, result := range catalogBootstrapMintPolicyResults(d.fullMethod) {
		if result.code != result.wantCode || result.handlerCalls != result.wantCalls {
			return false
		}
	}
	return true
}

type catalogBootstrapMintPolicyResult struct {
	name         string
	code         codes.Code
	wantCode     codes.Code
	handlerCalls int
	wantCalls    int
}

// Проверяем решение Unary на результате проверки сертификата и вызов обработчика.
func catalogBootstrapMintPolicyResults(method string) []catalogBootstrapMintPolicyResult {
	const allowedSAN = "spiffe://example.test/ns/bootstrap/sa/seeder"
	const otherSAN = "spiffe://example.test/ns/other/sa/seeder"
	ctx := context.Background()
	domain := grpcsrv.NewTrustDomain("example.test")
	allowed := grpcsrv.WithCertIdentityIn(ctx, domain, allowedSAN, true)
	wrongNamespace := grpcsrv.WithCertIdentityIn(ctx, domain, otherSAN, true)
	unverified := grpcsrv.WithCertIdentityIn(ctx, domain, allowedSAN, false)
	configured := config.BootstrapMintConfig{AllowedClientSANs: []string{allowedSAN}}
	cases := []struct {
		name      string
		ctx       context.Context
		settings  config.BootstrapMintConfig
		wantCode  codes.Code
		wantCalls int
	}{
		{"verified_allowed_SAN", allowed, configured, codes.OK, 1},
		{"same_service_account_other_namespace", wrongNamespace, configured, codes.PermissionDenied, 0},
		{"unverified_allowed_SAN", unverified, configured, codes.PermissionDenied, 0},
		{"no_certificate", ctx, configured, codes.PermissionDenied, 0},
		{"empty_allowlist", allowed, config.BootstrapMintConfig{}, codes.PermissionDenied, 0},
	}
	modes := []struct {
		name       string
		production bool
	}{{"production", true}, {"development", false}}

	info := &grpc.UnaryServerInfo{FullMethod: method}
	var results []catalogBootstrapMintPolicyResult
	for _, mode := range modes {
		for _, tc := range cases {
			policy := authzguard.NewCallerPolicy(mode.production, authzguard.GatewayFrontedInternalRPCs()).
				WithSANAllowlist(map[string][]string{authzguard.BootstrapMintFullMethod: tc.settings.AllowedSANs()})
			calls := 0
			_, err := policy.Unary()(tc.ctx, &iamv1.MintBootstrapTokenRequest{}, info, func(context.Context, any) (any, error) {
				calls++
				return &iamv1.MintBootstrapTokenResponse{}, nil
			})
			results = append(results, catalogBootstrapMintPolicyResult{
				name:         mode.name + "/" + tc.name,
				code:         status.Code(err),
				wantCode:     tc.wantCode,
				handlerCalls: calls,
				wantCalls:    tc.wantCalls,
			})
		}
	}
	return results
}

func TestCatalogBootstrapMintConfiguredCallerPolicy(t *testing.T) {
	for _, result := range catalogBootstrapMintPolicyResults(catalogBootstrapMintMethod) {
		t.Run(result.name, func(t *testing.T) {
			require.Equal(t, result.wantCode, result.code)
			require.Equal(t, result.wantCalls, result.handlerCalls)
		})
	}
}

func TestCatalogBootstrapMintJoinsOwnCatalog(t *testing.T) {
	inventory := readCatalogGrantInventory(t)
	owners := bootstrap_token.GrantDeclarations()
	require.Len(t, owners, 1)
	declaration := catalogGrantDeclarationOf(t, inventory, owners[0])
	require.Equal(t, catalogBootstrapMintCoordinate, declaration.coordinate)

	verbs := []catalogGrantVerb{catalogBootstrapMintCoordinate}
	census := judgeCatalogGrantDeclarations(verbs, []catalogGrantDeclaration{declaration})
	require.Empty(t, census.findings)
	require.Equal(t, 1, census.changing)

	declaration.requiresCheck = false
	declaration.effect = grantpolicy.UnchangedAccess
	census = judgeCatalogGrantDeclarations(verbs, []catalogGrantDeclaration{declaration})
	require.Equal(t, []string{catalogBootstrapMintCoordinate.String() + ": " + invalidCatalogGrantCheckRoute}, census.findings)
}
