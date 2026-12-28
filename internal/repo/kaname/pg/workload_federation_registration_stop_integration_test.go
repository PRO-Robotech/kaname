// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/identity_provider"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestIntegration_WorkloadRegistrationStopPreservesReplayAndRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	baseRepo := kanamepg.New(pool, nil)
	opsRepo := operations.NewRepo(pool, "kaname")
	ownerID := mustSeedUser(t, ctx, pool, "r4stopowner")
	acc := seedAccount(t, ctx, baseRepo, "r4-stop-registration", ownerID)
	accountID := string(acc.ID)
	owner := wave4UserCtx(string(ownerID), "2")
	rels := staticRelationChecker{
		"user:" + string(ownerID) + "#v_get@account:" + accountID:    true,
		"user:" + string(ownerID) + "#v_update@account:" + accountID: true,
	}
	fresh := &wave6MutableFreshness{}
	fresh.Set(time.Now().UTC(), true)
	handlers := func(registrationDisabled bool) (*identity_provider.Handler, *account.Handler) {
		repo := kanamepg.NewWorkloadFederationRepo(pool).WithRegistrationDisabled(registrationDisabled)
		idp := identity_provider.NewHandler(identity_provider.Config{
			Store:           repo,
			Accounts:        wave6AccountOwnerReader{repo: baseRepo},
			OpsRepo:         opsRepo,
			Relations:       rels,
			Freshness:       fresh,
			FreshnessWindow: 15 * time.Minute,
			PublicBaseURL:   "https://iam.kaname.test",
		})
		update := account.NewUpdateAccountUseCase(baseRepo, opsRepo).
			WithRelationStore(rels, nil).
			WithWorkloadFederation(repo).
			WithFreshness(fresh, 15*time.Minute)
		get := account.NewGetAccountUseCase(baseRepo).
			WithRelationStore(rels).
			WithWorkloadFederation(repo)
		return idp, account.NewHandler(nil, update, nil, get, nil)
	}

	const issuer = "https://r4-stop.example.test/k8s"
	_, publicKey := mustWave6Ed25519PEM(t)
	createIDP := func(name, requestKey string) *iamv1.CreateIdentityProviderRequest {
		return &iamv1.CreateIdentityProviderRequest{
			AccountId:      accountID,
			Name:           name,
			Purpose:        iamv1.IdentityProvider_WORKLOAD,
			IdempotencyKey: requestKey,
			Config: &iamv1.CreateIdentityProviderRequest_Workload{Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:                   issuer,
				Profile:                  "KUBERNETES",
				TrustMode:                "PINNED",
				AllowedAlgorithms:        []string{"EdDSA"},
				MaxJwtLifetimeSeconds:    3600,
				MaxAccessTokenTtlSeconds: 300,
				PinnedKeys:               []*iamv1.IdentityProviderPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: publicKey}},
			}},
		}
	}
	createCompat := func(name, requestKey string) *iamv1.UpdateAccountRequest {
		return &iamv1.UpdateAccountRequest{
			AccountId:  accountID,
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
			ExternalIssuerChange: &iamv1.ExternalIssuerChange{
				IdempotencyKey: requestKey,
				Command: &iamv1.ExternalIssuerChange_Create{Create: &iamv1.CreateExternalIssuerCommand{
					Name:                     name,
					Issuer:                   issuer,
					Profile:                  "KUBERNETES",
					TrustMode:                "PINNED",
					AllowedAlgorithms:        []string{"EdDSA"},
					MaxJwtLifetimeSeconds:    3600,
					MaxAccessTokenTtlSeconds: 300,
					PinnedKeys:               []*iamv1.ExternalIssuerPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: publicKey}},
				}},
			},
		}
	}

	openIDP, _ := handlers(false)
	const name, requestKey = "before-stop", "before-stop-request"
	created, err := openIDP.Create(owner, createIDP(name, requestKey))
	require.NoError(t, err)
	var existing iamv1.IdentityProvider
	require.NoError(t, created.GetResponse().UnmarshalTo(&existing))
	require.NotEmpty(t, existing.GetId())

	stoppedIDP, stoppedAccount := handlers(true)
	newIDPRequest := createIDP("new-idp", "new-idp-request")
	_, err = stoppedIDP.Create(owner, newIDPRequest)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "new WORKLOAD identity provider registrations are disabled")
	_, err = stoppedAccount.Update(owner, createCompat("new-compat", "new-compat-request"))
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "new WORKLOAD identity provider registrations are disabled")

	replayed, err := stoppedIDP.Create(owner, createIDP(name, requestKey))
	require.NoError(t, err)
	require.Equal(t, created.GetId(), replayed.GetId())
	replayed, err = stoppedAccount.Update(owner, createCompat(name, requestKey))
	require.NoError(t, err)
	require.Equal(t, created.GetId(), replayed.GetId())
	_, err = stoppedAccount.Update(owner, createCompat("modified", requestKey))
	require.Equal(t, codes.AlreadyExists, status.Code(err))

	listed, err := stoppedAccount.Get(owner, &iamv1.GetAccountRequest{AccountId: accountID, IncludeExternalIssuers: true})
	require.NoError(t, err)
	require.Len(t, listed.GetExternalIssuers().GetItems(), 1)
	require.Equal(t, existing.GetId(), listed.GetExternalIssuers().GetItems()[0].GetId())
	found, err := stoppedIDP.Get(owner, &iamv1.GetIdentityProviderRequest{ProviderId: existing.GetId()})
	require.NoError(t, err)
	require.Equal(t, existing.GetId(), found.GetId())

	// Activate against a non-empty backlog. Even a fully saturated ordinary
	// lane must leave the real RevokeKey mutation and its audit intact.
	store := auditdelivery.NewPGOutboxStore(pool)
	_, _, err = store.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	backlog, err := store.PendingCount(ctx)
	require.NoError(t, err)
	require.Positive(t, backlog)
	_, err = pool.Exec(ctx, `UPDATE kaname.workload_siem_budget SET max_depth = pending + 2, emergency_reserve = 2`)
	require.NoError(t, err)
	depth, reserve, err := store.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	require.Equal(t, backlog, depth-reserve)
	_, err = openIDP.Create(owner, createIDP("over-budget", "over-budget-request"))
	require.Error(t, err)
	var sourceKeyID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM kaname.external_issuer_keys WHERE provider_id = $1 AND kid = 'k1'`, existing.GetId()).Scan(&sourceKeyID))
	ban, err := stoppedIDP.RevokeKey(owner, &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId:     existing.GetId(),
		ExpectedEtag:   found.GetEtag(),
		KeyId:          sourceKeyID,
		Reason:         "planned operational test",
		IdempotencyKey: "ban-while-stopped",
	})
	require.NoError(t, err)
	require.True(t, ban.GetDone())
	require.Nil(t, ban.GetError())

	var registrations, keyBans int
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE event_type = 'iam.workload_federation.issuer_created'),
       count(*) FILTER (WHERE event_type = 'iam.workload_federation.key_revoked')
  FROM kaname.audit_outbox WHERE tenant_account_id = $1`, accountID).Scan(&registrations, &keyBans))
	require.Equal(t, 1, registrations, "stopped registrations and replays must emit no creation events")
	require.Equal(t, 1, keyBans, "the emergency ban must still be audited")
	var banPersisted bool
	require.NoError(t, pool.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM kaname.external_issuer_key_revocations WHERE provider_id = $1 AND key_id = $2)`,
		existing.GetId(), sourceKeyID).Scan(&banPersisted))
	require.True(t, banPersisted)

	var pending int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT pending FROM kaname.workload_siem_budget`).Scan(&pending))
	require.Equal(t, backlog+1, pending)
	_, err = pool.Exec(ctx, `UPDATE kaname.workload_siem_budget SET max_depth=10000,emergency_reserve=1000`)
	require.NoError(t, err)
	reopened, err := openIDP.Create(owner, newIDPRequest)
	require.NoError(t, err)
	require.True(t, reopened.GetDone())
	require.Nil(t, reopened.GetError())
}
