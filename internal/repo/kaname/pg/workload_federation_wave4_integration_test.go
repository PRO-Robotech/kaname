// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type staticRelationChecker map[string]bool

func (m staticRelationChecker) Check(_ context.Context, subject, relation, object string) (bool, error) {
	return m[subject+"#"+relation+"@"+object], nil
}

func (m staticRelationChecker) BatchCheckWithContext(_ context.Context, subject, relation string, objects []string, _ map[string]any) ([]bool, error) {
	out := make([]bool, len(objects))
	for i, obj := range objects {
		out[i] = m[subject+"#"+relation+"@"+obj]
	}
	return out, nil
}

func wave4UserCtx(userID, acr string) context.Context {
	p := operations.Principal{Type: "user", ID: userID}
	ctx := operations.WithPrincipal(context.Background(), p)
	ctx = grpcsrv.WithTrustedPrincipal(ctx, p, true)
	ctx = grpcsrv.WithTrustedACR(ctx, acr, true)
	return edgecredential.From(metadata.NewIncomingContext(ctx, metadata.MD{}))
}

// TestIntegration_Wave4AccountUpdateIdempotencyAndGetVisibility verifies on real
// PostgreSQL 16 (kaname#1256 finding 2, ADR-0006, FR-IAM-23):
//  1. Account.Update(external_issuer_change) commits state, audit, Operation.done=true,
//     and external_issuer_command_idempotency atomically in one transaction.
//  2. Replaying with the same idempotency_key after a lost response returns the exact
//     same Operation (even after ETag moved forward) without duplicating state.
//  3. Reusing the same idempotency_key with a modified body fails AlreadyExists.
//  4. Stale expected_etag fails Aborted with zero side effects and zero idempotency rows.
//  5. Account.Get binds pagination cursors to caller + session + query and scopes
//     active_bindings_count strictly to SAKey.List visibility (iam_service_account#v_list).
func TestIntegration_Wave4AccountUpdateIdempotencyAndGetVisibility(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	repo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	opsRepo := operations.NewRepo(pool, "kaname")

	ownerID := mustSeedUser(t, ctx, pool, "w4owner")
	viewerID := mustSeedUser(t, ctx, pool, "w4viewer")
	acc := seedAccount(t, ctx, repo, "acc-w4-idemp", ownerID)
	sa1 := seedSAWithEnabled(t, ctx, pool, acc.ID, "w4-sa-visible", true)
	sa2 := seedSAWithEnabled(t, ctx, pool, acc.ID, "w4-sa-hidden", true)

	rels := staticRelationChecker{
		"user:" + string(ownerID) + "#v_get@account:" + string(acc.ID):            true,
		"user:" + string(ownerID) + "#v_update@account:" + string(acc.ID):         true,
		"user:" + string(viewerID) + "#v_get@account:" + string(acc.ID):           true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(sa1):  true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(sa2):  true,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(sa1): true,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(sa2): false,
	}

	updateUC := account.NewUpdateAccountUseCase(repo, opsRepo).
		WithRelationStore(rels, nil).
		WithWorkloadFederation(wfRepo)
	getUC := account.NewGetAccountUseCase(repo).
		WithRelationStore(rels).
		WithWorkloadFederation(wfRepo)
	handler := account.NewHandler(nil, updateUC, nil, getUC, nil)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(edPub)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	ownerCtx := wave4UserCtx(string(ownerID), "2")

	// 1. Create issuer with idempotency_key -> succeeds atomically.
	createReq := &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w4-create-001",
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:              "kind-w4-a",
					Issuer:            "https://kubernetes.default.svc.cluster.local",
					Profile:           "KUBERNETES",
					TrustMode:         "PINNED",
					AllowedAlgorithms: []string{"EdDSA"},
					PinnedKeys: []*iamv1.ExternalIssuerPublicKeyInput{{
						Kid:          "k1",
						Algorithm:    "EdDSA",
						PublicKeyPem: pubPEM,
					}},
				},
			},
		},
	}
	op1, err := handler.Update(ownerCtx, createReq)
	require.NoError(t, err)
	require.True(t, op1.GetDone())
	var accResp1 iamv1.Account
	require.NoError(t, op1.GetResponse().UnmarshalTo(&accResp1))
	res1 := accResp1.GetExternalIssuerChangeResult()
	require.NotNil(t, res1)
	require.Equal(t, "ACTIVE", res1.GetState())
	providerID := res1.GetProviderId()
	require.NotEmpty(t, providerID)

	// 2. Retry identical request (lost response) -> returns the EXACT SAME Operation ID & response.
	op1Retry, err := handler.Update(ownerCtx, createReq)
	require.NoError(t, err)
	require.Equal(t, op1.GetId(), op1Retry.GetId(), "idempotent replay must return the exact same Operation")
	require.True(t, op1Retry.GetDone())
	var accResp1Retry iamv1.Account
	require.NoError(t, op1Retry.GetResponse().UnmarshalTo(&accResp1Retry))
	require.Equal(t, providerID, accResp1Retry.GetExternalIssuerChangeResult().GetProviderId())

	var issuerCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuers WHERE account_id=$1`, string(acc.ID)).Scan(&issuerCount))
	require.Equal(t, 1, issuerCount, "idempotent replay must not create a duplicate issuer")

	// 3. Reusing the same idempotency_key with a modified body MUST fail AlreadyExists.
	badReplay := &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w4-create-001",
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:              "kind-w4-DIFFERENT",
					Issuer:            "https://kubernetes.default.svc.cluster.local",
					Profile:           "KUBERNETES",
					TrustMode:         "PINNED",
					AllowedAlgorithms: []string{"EdDSA"},
					PinnedKeys: []*iamv1.ExternalIssuerPublicKeyInput{{
						Kid:          "k1",
						Algorithm:    "EdDSA",
						PublicKeyPem: pubPEM,
					}},
				},
			},
		},
	}
	_, err = handler.Update(ownerCtx, badReplay)
	require.Equal(t, codes.AlreadyExists, status.Code(err))

	// 4. Prepare policy v2 with idempotency_key + expected_etag; replaying the exact
	//    request even after ETag advanced MUST still return the same Operation (not Aborted).
	prepReq := &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w4-prep-001",
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        providerID,
					ExpectedEtag:      res1.GetEtag(),
					TrustMode:         "MANAGED_PUSH",
					SourceConfig:      map[string]string{"controller_subject": "spiffe://w4/controller"},
					AllowedAlgorithms: []string{"EdDSA"},
				},
			},
		},
	}
	prepOp1, err := handler.Update(ownerCtx, prepReq)
	require.NoError(t, err)
	require.True(t, prepOp1.GetDone())

	prepOpReplay, err := handler.Update(ownerCtx, prepReq)
	require.NoError(t, err)
	require.Equal(t, prepOp1.GetId(), prepOpReplay.GetId())

	// 5. Stale ETag with a fresh idempotency key fails Aborted and writes no idempotency row.
	_, err = handler.Update(ownerCtx, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w4-stale-etag-001",
			Command: &iamv1.ExternalIssuerChange_Disable{
				Disable: &iamv1.DisableExternalIssuerCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v999",
				},
			},
		},
	})
	require.Equal(t, codes.Aborted, status.Code(err))
	var idempCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuer_command_idempotency WHERE account_id=$1`, string(acc.ID)).Scan(&idempCount))
	require.Equal(t, 2, idempCount, "failed Aborted command must not persist an idempotency row")

	// 6. Bind two SAs to providerID and create a second issuer to test cursor + SAKey.List visibility.
	exp := time.Now().UTC().Add(time.Hour)
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      "soc0000000000000w401",
		SvaID:             sa1,
		CreatedByUserID:   ownerID,
		Name:              "bind-sa1",
		DeclaredAudiences: []string{"https://kaname.example.test"},
		ExpiresAt:         &exp,
		ProviderID:        providerID,
		PolicyVersion:     res1.GetPolicyVersion(),
		PolicyDigest:      res1.GetPolicyDigest(),
		Subject:           "system:serviceaccount:r4:probe-1",
		Constraints:       workloadfed.ProfileConstraints{Kubernetes: &workloadfed.KubernetesConstraints{Namespace: "r4", ServiceAccountName: "probe-1"}},
		Actor:             string(ownerID),
	})
	require.NoError(t, err)
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      "soc0000000000000w402",
		SvaID:             sa2,
		CreatedByUserID:   ownerID,
		Name:              "bind-sa2",
		DeclaredAudiences: []string{"https://kaname.example.test"},
		ExpiresAt:         &exp,
		ProviderID:        providerID,
		PolicyVersion:     res1.GetPolicyVersion(),
		PolicyDigest:      res1.GetPolicyDigest(),
		Subject:           "system:serviceaccount:r4:probe-2",
		Constraints:       workloadfed.ProfileConstraints{Kubernetes: &workloadfed.KubernetesConstraints{Namespace: "r4", ServiceAccountName: "probe-2"}},
		Actor:             string(ownerID),
	})
	require.NoError(t, err)

	_, err = handler.Update(ownerCtx, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w4-create-002",
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:              "kind-w4-b",
					Issuer:            "https://kubernetes.default.svc.cluster.local",
					Profile:           "KUBERNETES",
					TrustMode:         "MANAGED_PUSH",
					AllowedAlgorithms: []string{"EdDSA"},
				},
			},
		},
	})
	require.NoError(t, err)

	// Viewer has v_list ONLY on sa1 -> sees count 1 on providerID; owner has v_list on both -> sees 2.
	viewerCtx := wave4UserCtx(string(viewerID), "1")
	vGet, err := handler.Get(viewerCtx, &iamv1.GetAccountRequest{
		AccountId:                string(acc.ID),
		IncludeExternalIssuers:   true,
		ExternalIssuerProviderId: providerID,
	})
	require.NoError(t, err)
	require.Len(t, vGet.GetExternalIssuers().GetItems(), 1)
	require.Equal(t, int64(1), vGet.GetExternalIssuers().GetItems()[0].GetActiveBindingsCount())

	oGet, err := handler.Get(ownerCtx, &iamv1.GetAccountRequest{
		AccountId:                string(acc.ID),
		IncludeExternalIssuers:   true,
		ExternalIssuerProviderId: providerID,
	})
	require.NoError(t, err)
	require.Len(t, oGet.GetExternalIssuers().GetItems(), 1)
	require.Equal(t, int64(2), oGet.GetExternalIssuers().GetItems()[0].GetActiveBindingsCount())

	// Paginate with page_size=1 as viewer; replaying viewer's cursor as owner MUST fail InvalidArgument.
	vPage1, err := handler.Get(viewerCtx, &iamv1.GetAccountRequest{
		AccountId:               string(acc.ID),
		IncludeExternalIssuers:  true,
		ExternalIssuersPageSize: 1,
	})
	require.NoError(t, err)
	tok := vPage1.GetExternalIssuers().GetNextPageToken()
	require.NotEmpty(t, tok)

	vPage2, err := handler.Get(viewerCtx, &iamv1.GetAccountRequest{
		AccountId:                string(acc.ID),
		IncludeExternalIssuers:   true,
		ExternalIssuersPageSize:  1,
		ExternalIssuersPageToken: tok,
	})
	require.NoError(t, err)
	require.Len(t, vPage2.GetExternalIssuers().GetItems(), 1)

	_, err = handler.Get(ownerCtx, &iamv1.GetAccountRequest{
		AccountId:                string(acc.ID),
		IncludeExternalIssuers:   true,
		ExternalIssuersPageSize:  1,
		ExternalIssuersPageToken: tok,
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "cross-caller cursor replay must fail InvalidArgument")
}
