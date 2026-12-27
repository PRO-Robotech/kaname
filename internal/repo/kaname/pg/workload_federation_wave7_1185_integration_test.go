// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/identity_provider"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func awaitPGOperation(t *testing.T, ctx context.Context, opsRepo operations.Repo, opID string) *operations.Operation {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		op, err := opsRepo.Get(ctx, opID)
		require.NoError(t, err)
		if op.Done {
			return op
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("operation %s did not complete within 10s", opID)
	return nil
}

// TestIntegration_Wave7_1185_IdempotencyVisibilityCompatRenameAndReplaceList proves
// all 4 kaname#1185 review items from PR kaname#1256 re-review (ADR-0009, FR-IAM-34..36):
//  1. Mandatory expected_etag & idempotency_key + lost-response replay + modified
//     command conflict + cross-surface equivalent replay between IdentityProviderService
//     and compatible Account.Update(external_issuer_change).
//  2. Filtered activeBindingsCount consistency across Get, List, Account.Get,
//     immediate Operation response, replay, and Operation.Get after authority drop.
//  3. Preservation of separate SYSTEM origins via legacy Account.Update(preparePolicy)
//     (and refusal of silent origin expansion or dropping separate SYSTEM origins).
//  4. Stability of id and assertion_audience upon rename (with DB immutability guard),
//     plus SAKey.Replace failure before policy v2 snapshot readiness preserving v1
//     and full SAKey.List binding inspection before and after cutover.
func TestIntegration_Wave7_1185_IdempotencyVisibilityCompatRenameAndReplaceList(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	opsRepo := operations.NewRepo(pool, "kaname")
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	saClientRepo := kanamepg.NewSAOAuthClientRepo(pool)
	txBeg := kanamepg.NewPoolTxBeginner(pool)

	ownerID := mustSeedUser(t, ctx, pool, "w7own")
	viewerID := mustSeedUser(t, ctx, pool, "w7vw")
	acc := seedAccount(t, ctx, baseRepo, "acc-w7-1185", ownerID)
	saVis := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-w7-vis", true)
	saHid := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-w7-hid", true)

	rels := staticRelationChecker{
		"user:" + string(ownerID) + "#v_get@account:" + string(acc.ID):              true,
		"user:" + string(ownerID) + "#v_update@account:" + string(acc.ID):           true,
		"user:" + string(viewerID) + "#v_get@account:" + string(acc.ID):             true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(saVis):  true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(saHid):  false,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(saVis): true,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(saHid): false,
	}

	fresh := &wave6MutableFreshness{}
	fresh.Set(time.Now().UTC(), true)

	idpHandler := identity_provider.NewHandler(identity_provider.Config{
		Store:                    wfRepo,
		Accounts:                 wave6AccountOwnerReader{repo: baseRepo},
		OpsRepo:                  opsRepo,
		Relations:                rels,
		Freshness:                fresh,
		FreshnessWindow:          15 * time.Minute,
		WebAuthn:                 wave6WebAuthnStub{enrolled: true},
		PublicBaseURL:            "https://iam.kaname.test",
		HumanLoginRuntimeEnabled: false,
	})
	updateUC := account.NewUpdateAccountUseCase(baseRepo, opsRepo).
		WithRelationStore(rels, nil).
		WithWorkloadFederation(wfRepo).
		WithFreshness(fresh, 15*time.Minute)
	getUC := account.NewGetAccountUseCase(baseRepo).
		WithRelationStore(rels).
		WithWorkloadFederation(wfRepo)
	acctHandler := account.NewHandler(nil, updateUC, nil, getUC, nil)

	issueKeyUC := sa_keys.NewIssueSAKeyUseCase(saClientRepo, txBeg, opsRepo).
		WithOwnIssuance().
		WithWorkloadFederation(wfRepo)
	listKeysUC := sa_keys.NewListSAKeysUseCase(saClientRepo).
		WithWorkloadFederation(wfRepo)
	revokeKeyUC := sa_keys.NewRevokeSAKeyUseCase(saClientRepo, txBeg, opsRepo).
		WithWorkloadFederation(wfRepo)
	saKeyHandler := sa_keys.NewHandler(issueKeyUC, revokeKeyUC, listKeysUC)

	ownerACR2 := wave4UserCtx(string(ownerID), "2")
	viewerACR1 := wave4UserCtx(string(viewerID), "1")

	privK1, pemK1 := mustWave6Ed25519PEM(t)
	privK2, pemK2 := mustWave6Ed25519PEM(t)

	// 1. Mandatory idempotency_key on both surfaces + cross-surface equivalent replay.
	_, err = idpHandler.Create(ownerACR2, &iamv1.CreateIdentityProviderRequest{
		AccountId: string(acc.ID),
		Name:      "no-idemp-key",
		Purpose:   iamv1.IdentityProvider_WORKLOAD,
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer: "https://w7.example.test/k8s", Profile: "KUBERNETES", TrustMode: "PINNED",
				AllowedAlgorithms: []string{"EdDSA"},
				PinnedKeys:        []*iamv1.IdentityProviderPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
			},
		},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must fail InvalidArgument on IdentityProviderService.Create")

	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name: "no-idemp-acct", Issuer: "https://w7.example.test/k8s", Profile: "KUBERNETES", TrustMode: "PINNED",
					AllowedAlgorithms: []string{"EdDSA"},
					PinnedKeys:        []*iamv1.ExternalIssuerPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
				},
			},
		},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must fail InvalidArgument on Account.Update(external_issuer_change)")

	// Create via IdentityProviderService with idempotency_key "w7-cross-create-1".
	createIDP := &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "w7-prod-k8s",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "w7-cross-create-1",
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:                   "https://w7.example.test/k8s",
				Profile:                  "KUBERNETES",
				TrustMode:                "PINNED",
				AllowedAlgorithms:        []string{"EdDSA"},
				MaxJwtLifetimeSeconds:    3600,
				MaxAccessTokenTtlSeconds: 300,
				PinnedKeys:               []*iamv1.IdentityProviderPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
			},
		},
	}
	createIDPOp, err := idpHandler.Create(ownerACR2, createIDP)
	require.NoError(t, err)
	var idpV1 iamv1.IdentityProvider
	require.NoError(t, createIDPOp.GetResponse().UnmarshalTo(&idpV1))
	require.NotEmpty(t, idpV1.GetId())
	require.Equal(t, "v1", idpV1.GetEtag())

	// Lost response -> retry exact equivalent command through compatible Account.Update -> MUST return the EXACT SAME Operation!
	createCompatReplay, err := acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w7-cross-create-1",
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:                     "w7-prod-k8s",
					Issuer:                   "https://w7.example.test/k8s",
					Profile:                  "KUBERNETES",
					TrustMode:                "PINNED",
					AllowedAlgorithms:        []string{"EdDSA"},
					MaxJwtLifetimeSeconds:    3600,
					MaxAccessTokenTtlSeconds: 300,
					PinnedKeys:               []*iamv1.ExternalIssuerPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
				},
			},
		},
	})
	require.NoError(t, err)
	require.Equal(t, createIDPOp.GetId(), createCompatReplay.GetId(), "semantically equivalent cross-surface retry must return the exact same Operation")

	// Modified command under the same idempotency_key via Account.Update MUST fail AlreadyExists!
	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w7-cross-create-1",
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:                     "w7-prod-k8s-MODIFIED",
					Issuer:                   "https://w7.example.test/k8s",
					Profile:                  "KUBERNETES",
					TrustMode:                "PINNED",
					AllowedAlgorithms:        []string{"EdDSA"},
					MaxJwtLifetimeSeconds:    3600,
					MaxAccessTokenTtlSeconds: 300,
					PinnedKeys:               []*iamv1.ExternalIssuerPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
				},
			},
		},
	})
	require.Equal(t, codes.AlreadyExists, status.Code(err), "modified command under same idempotency_key must fail AlreadyExists")
	oldIDPDigest, err := shared.PreviousFederationRequestDigest(createIDP, workloadfed.CommandCreateIssuer, string(acc.ID), false)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kaname.external_issuer_command_idempotency SET request_digest = $1 WHERE operation_id = $2`, oldIDPDigest[:], createIDPOp.GetId())
	require.NoError(t, err)
	oldIDPReplay, err := idpHandler.Create(ownerACR2, createIDP)
	require.NoError(t, err)
	require.Equal(t, createIDPOp.GetId(), oldIDPReplay.GetId())

	// 2. Bind provider to BOTH saVis (visible to owner & viewer) and saHid (hidden from owner & viewer),
	//    then verify activeBindingsCount == 1 (NOT 2!) across Get, List, Account.Get, immediate Operation, replay, and Operation.Get!
	pol1 := idpV1.GetWorkload().GetPolicies()[0]
	issueVisInit, err := saKeyHandler.Issue(ownerACR2, &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(saVis),
		Name:             "w7-vis-key-v1",
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{"https://iam.kaname.test"},
		FederatedReference: &iamv1.FederatedReference{
			ProviderId:    idpV1.GetId(),
			PolicyVersion: pol1.GetVersion(),
			PolicyDigest:  pol1.GetDigest(),
			Subject:       "system:serviceaccount:r4:vis",
		},
	})
	require.NoError(t, err)
	issueVisDone := awaitPGOperation(t, ctx, opsRepo, issueVisInit.GetId())
	require.Nil(t, issueVisDone.Error, "SAKey.Issue on ready v1 must succeed")
	var issueVisResp iamv1.IssueSAKeyResponse
	require.NoError(t, issueVisDone.Response.UnmarshalTo(&issueVisResp))
	visKey1ID := issueVisResp.GetKeyId()
	require.NotEmpty(t, visKey1ID)

	hidKeyID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: hidKeyID, SvaID: saHid, CreatedByUserID: ownerID, Name: "w7-hid-key-v1",
		DeclaredAudiences: []string{"https://iam.kaname.test"}, ProviderID: idpV1.GetId(),
		PolicyVersion: pol1.GetVersion(), PolicyDigest: pol1.GetDigest(),
		Subject: "system:serviceaccount:r4:hid", Actor: string(ownerID),
	})
	require.NoError(t, err)

	// Get and List for viewer (SAKey.List only on saVis) MUST report 1, NEVER 2!
	gotViewer, err := idpHandler.Get(viewerACR1, &iamv1.GetIdentityProviderRequest{ProviderId: idpV1.GetId()})
	require.NoError(t, err)
	require.Equal(t, int64(1), gotViewer.GetWorkload().GetActiveBindingsCount(), "IdentityProvider.Get must return filtered activeBindingsCount")

	listViewer, err := idpHandler.List(viewerACR1, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID), Purpose: iamv1.IdentityProvider_WORKLOAD,
	})
	require.NoError(t, err)
	require.Len(t, listViewer.GetIdentityProviders(), 1)
	require.Equal(t, int64(1), listViewer.GetIdentityProviders()[0].GetWorkload().GetActiveBindingsCount(), "IdentityProvider.List must match Get filtered count")

	acctViewer, err := acctHandler.Get(viewerACR1, &iamv1.GetAccountRequest{
		AccountId: string(acc.ID), IncludeExternalIssuers: true, ExternalIssuerProviderId: idpV1.GetId(),
	})
	require.NoError(t, err)
	require.Len(t, acctViewer.GetExternalIssuers().GetItems(), 1)
	require.Equal(t, int64(1), acctViewer.GetExternalIssuers().GetItems()[0].GetActiveBindingsCount(), "Account.Get must match Get/List filtered count")

	// PreparePolicy v2 (MANAGED_PUSH, NOT_READY until snapshot published!) by owner who only has v_list on saVis:
	// immediate Operation response MUST report filtered activeBindingsCount == 1 (NOT 2)!
	prepV2Op, err := idpHandler.PreparePolicy(ownerACR2, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpV1.GetId(),
		ExpectedEtag:      idpV1.GetEtag(),
		IdempotencyKey:    "w7-prep-v2-mp",
		TrustMode:         "MANAGED_PUSH",
		SourceConfig:      map[string]string{"source_ref": "cluster-w7"},
		AllowedAlgorithms: []string{"EdDSA"},
	})
	require.NoError(t, err)
	var idpV2 iamv1.IdentityProvider
	require.NoError(t, prepV2Op.GetResponse().UnmarshalTo(&idpV2))
	require.NotEmpty(t, idpV2.GetEtag())
	require.NotEqual(t, idpV1.GetEtag(), idpV2.GetEtag())
	require.Equal(t, int64(1), idpV2.GetWorkload().GetActiveBindingsCount(), "immediate Operation response must return filtered activeBindingsCount")

	// Drop owner's v_list on saVis -> Get/List drop to 0, idempotent replay & Operation.Get MUST NOT leak hidden or stale binding counts!
	rels["user:"+string(ownerID)+"#v_list@iam_service_account:"+string(saVis)] = false
	gotOwnerZero, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: idpV1.GetId()})
	require.NoError(t, err)
	require.Equal(t, int64(0), gotOwnerZero.GetWorkload().GetActiveBindingsCount())

	listOwnerZero, err := idpHandler.List(ownerACR2, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID), Purpose: iamv1.IdentityProvider_WORKLOAD,
	})
	require.NoError(t, err)
	require.Equal(t, int64(0), listOwnerZero.GetIdentityProviders()[0].GetWorkload().GetActiveBindingsCount())

	prepV2Replay, err := idpHandler.PreparePolicy(ownerACR2, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpV1.GetId(),
		ExpectedEtag:      idpV1.GetEtag(),
		IdempotencyKey:    "w7-prep-v2-mp",
		TrustMode:         "MANAGED_PUSH",
		SourceConfig:      map[string]string{"source_ref": "cluster-w7"},
		AllowedAlgorithms: []string{"EdDSA"},
	})
	require.NoError(t, err)
	require.Equal(t, prepV2Op.GetId(), prepV2Replay.GetId())
	var replayPB iamv1.IdentityProvider
	require.NoError(t, prepV2Replay.GetResponse().UnmarshalTo(&replayPB))
	require.Equal(t, int64(0), replayPB.GetWorkload().GetActiveBindingsCount(), "replayed Operation must never leak stale hidden counts")

	// Reading Operation via PublicOperationHandler (Operation.Get) returns sanitized receipt after authority drop!
	pubOps := shared.PublicOperationHandler(opsRepo)
	gotOp, err := pubOps.Get(ownerACR2, &operationpb.GetOperationRequest{OperationId: prepV2Op.GetId()})
	require.NoError(t, err)
	require.Equal(t, prepV2Op.GetId(), gotOp.GetId())
	require.True(t, gotOp.GetDone())
	if gotOp.GetResponse() != nil && gotOp.GetResponse().GetTypeUrl() == "type.googleapis.com/kaname.cloud.iam.v1.IdentityProvider" {
		var opGetPB iamv1.IdentityProvider
		require.NoError(t, gotOp.GetResponse().UnmarshalTo(&opGetPB))
		require.Equal(t, int64(0), opGetPB.GetWorkload().GetActiveBindingsCount(), "Operation.Get must never leak hidden SA binding count after authority change")
	}

	// 3. SAKey.Replace targeting unready policy v2 (active_generation=0) MUST fail FailedPrecondition
	//    and preserve existing v1 binding (confirmed by SAKey.List and live VerifySubjectToken)!
	var pol2 *iamv1.WorkloadIdentityProviderPolicy
	for _, p := range idpV2.GetWorkload().GetPolicies() {
		if p.GetVersion() == 2 {
			pol2 = p
		}
	}
	require.NotNil(t, pol2)
	require.Equal(t, iamv1.IdentityProvider_NOT_READY, pol2.GetReadiness())

	repEarlyInit, err := saKeyHandler.Issue(ownerACR2, &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(saVis),
		Name:             "w7-vis-key-v2-too-early",
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{"https://iam.kaname.test"},
		ReplacesKeyId:    visKey1ID,
		FederatedReference: &iamv1.FederatedReference{
			ProviderId:    idpV1.GetId(),
			PolicyVersion: pol2.GetVersion(),
			PolicyDigest:  pol2.GetDigest(),
			Subject:       "system:serviceaccount:r4:vis",
		},
	})
	if err != nil {
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "sync SAKey.Replace before v2 snapshot readiness must fail FailedPrecondition")
	} else {
		repEarlyDone := awaitPGOperation(t, ctx, opsRepo, repEarlyInit.GetId())
		require.NotNil(t, repEarlyDone.Error, "async SAKey.Replace before v2 snapshot readiness must fail")
		require.Equal(t, codes.FailedPrecondition, codes.Code(repEarlyDone.Error.GetCode()), "async SAKey.Replace before v2 snapshot readiness must fail FailedPrecondition")
	}

	// Confirm via SAKey.List that v1 key is completely untouched and still active!
	listBeforeReady, err := saKeyHandler.List(ownerACR2, &iamv1.ListSAKeysRequest{ServiceAccountId: string(saVis)})
	require.NoError(t, err)
	require.Len(t, listBeforeReady.GetKeys(), 1)
	require.Equal(t, visKey1ID, listBeforeReady.GetKeys()[0].GetId())
	require.Equal(t, int64(1), listBeforeReady.GetKeys()[0].GetFederatedReference().GetPolicyVersion())
	require.Equal(t, pol1.GetDigest(), listBeforeReady.GetKeys()[0].GetFederatedReference().GetPolicyDigest())
	require.Equal(t, "system:serviceaccount:r4:vis", listBeforeReady.GetKeys()[0].GetFederatedReference().GetSubject())

	verifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{OwnIssuer: "https://iam.kaname.test", Store: wfRepo})
	require.NoError(t, err)
	signEd := func(priv any, kid, sub, aud string) string {
		now := time.Now().UTC()
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
			"iss": "https://w7.example.test/k8s", "sub": sub, "aud": []string{aud},
			"iat": now.Add(-2 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		tok.Header["kid"] = kid
		s, serr := tok.SignedString(priv)
		require.NoError(t, serr)
		return s
	}
	v1Verified, err := verifier.VerifySubjectToken(ctx, signEd(privK1, "k1", "system:serviceaccount:r4:vis", idpV1.GetWorkload().GetAssertionAudience()))
	require.NoError(t, err, "preserved v1 binding must continue verifying after rejected Replace")
	require.Equal(t, visKey1ID, v1Verified.Binding.CredentialID)

	// Publish snapshot for v2 -> Replace succeeds, SAKey.List reflects full v2 binding metadata and old v1 key is revoked!
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: idpV1.GetId(), PolicyVersion: 2, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "k2", Algorithm: "EdDSA", PublicKeyPEM: pemK2}}, Actor: string(ownerID),
	})
	require.NoError(t, err)

	replaceOKInit, err := saKeyHandler.Issue(ownerACR2, &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(saVis),
		Name:             "w7-vis-key-v2-ready",
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{"https://iam.kaname.test"},
		ReplacesKeyId:    visKey1ID,
		FederatedReference: &iamv1.FederatedReference{
			ProviderId:    idpV1.GetId(),
			PolicyVersion: pol2.GetVersion(),
			PolicyDigest:  pol2.GetDigest(),
			Subject:       "system:serviceaccount:r4:vis",
		},
	})
	require.NoError(t, err)
	replaceOKDone := awaitPGOperation(t, ctx, opsRepo, replaceOKInit.GetId())
	require.Nil(t, replaceOKDone.Error, "SAKey.Replace after v2 snapshot readiness must succeed")
	var replaceOKResp iamv1.IssueSAKeyResponse
	require.NoError(t, replaceOKDone.Response.UnmarshalTo(&replaceOKResp))
	visKey2ID := replaceOKResp.GetKeyId()
	require.NotEmpty(t, visKey2ID)
	require.NotEqual(t, visKey1ID, visKey2ID)

	listAfterReplace, err := saKeyHandler.List(ownerACR2, &iamv1.ListSAKeysRequest{ServiceAccountId: string(saVis)})
	require.NoError(t, err)
	require.Len(t, listAfterReplace.GetKeys(), 1, "replaced key v1 must be removed from active SAKey.List and replaced by v2")
	k2 := listAfterReplace.GetKeys()[0]
	require.Equal(t, visKey2ID, k2.GetId())
	require.NotEqual(t, visKey1ID, k2.GetId())
	require.Equal(t, idpV1.GetId(), k2.GetFederatedReference().GetProviderId())
	require.Equal(t, int64(2), k2.GetFederatedReference().GetPolicyVersion())
	require.Equal(t, pol2.GetDigest(), k2.GetFederatedReference().GetPolicyDigest())
	require.Equal(t, "system:serviceaccount:r4:vis", k2.GetFederatedReference().GetSubject())

	// 4. Rename stability: renaming external_issuers.name preserves exact ID & assertionAudience,
	//    while DB trigger forbids mutating assertion_audience, issuer, purpose, or account_id.
	origID := idpV1.GetId()
	origAud := idpV1.GetWorkload().GetAssertionAudience()
	_, err = pool.Exec(ctx, `UPDATE kaname.external_issuers SET name = 'w7-prod-k8s-renamed' WHERE id = $1`, origID)
	require.NoError(t, err)

	afterRename, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: origID})
	require.NoError(t, err)
	require.Equal(t, "w7-prod-k8s-renamed", afterRename.GetName())
	require.Equal(t, origID, afterRename.GetId())
	require.Equal(t, origAud, afterRename.GetWorkload().GetAssertionAudience(), "assertionAudience must stay identical across rename")

	v2AfterRename, err := verifier.VerifySubjectToken(ctx, signEd(privK2, "k2", "system:serviceaccount:r4:vis", origAud))
	require.NoError(t, err, "active v2 token exchange must keep working after provider rename")
	require.Equal(t, visKey2ID, v2AfterRename.Binding.CredentialID)

	_, err = pool.Exec(ctx, `UPDATE kaname.external_issuers SET assertion_audience = 'https://tampered.invalid/r4/x' WHERE id = $1`, origID)
	require.Error(t, err, "DB immutability guard must reject mutating assertion_audience")

	// 5. Legacy Account.Update(preparePolicy) preserves separate SYSTEM origins (and forbids silent expansion or drop).
	opSys, err := idpHandler.Create(ownerACR2, &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "w7-sys-origins",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "w7-create-sys-origins",
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{
				{Origin: "https://oidc.compat.test", Mode: iamv1.TransportTrustOrigin_SYSTEM},
				{Origin: "https://jwks-cdn.compat.test", Mode: iamv1.TransportTrustOrigin_SYSTEM},
			},
		},
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:            "https://oidc.compat.test",
				Profile:           "GITLAB_CI",
				TrustMode:         "OIDC_JWKS",
				SourceConfig:      map[string]string{"discovery_url": "https://oidc.compat.test/.well-known/openid-configuration"},
				AllowedAlgorithms: []string{"RS256"},
			},
		},
	})
	require.NoError(t, err)
	var idpSys iamv1.IdentityProvider
	require.NoError(t, opSys.GetResponse().UnmarshalTo(&idpSys))
	require.Len(t, idpSys.GetTransportTrust().GetOrigins(), 2)

	// Legacy Account.Update(preparePolicy) on approved origin preserves BOTH separate SYSTEM origins!
	compatPrepare := &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w7-compat-preserve-sys",
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        idpSys.GetId(),
					ExpectedEtag:      idpSys.GetEtag(),
					TrustMode:         "OIDC_JWKS",
					SourceConfig:      map[string]string{"discovery_url": "https://oidc.compat.test/v2/.well-known/openid-configuration"},
					AllowedAlgorithms: []string{"RS256", "ES256"},
				},
			},
		},
	}
	opCompatSys, err := acctHandler.Update(ownerACR2, compatPrepare)
	require.NoError(t, err)
	require.True(t, opCompatSys.GetDone())

	afterCompatSys, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: idpSys.GetId()})
	require.NoError(t, err)
	require.Len(t, afterCompatSys.GetTransportTrust().GetOrigins(), 2, "separate SYSTEM origins must be preserved across legacy Account.Update")
	gotOrigins := []string{
		afterCompatSys.GetTransportTrust().GetOrigins()[0].GetOrigin(),
		afterCompatSys.GetTransportTrust().GetOrigins()[1].GetOrigin(),
	}
	require.ElementsMatch(t, []string{"https://oidc.compat.test", "https://jwks-cdn.compat.test"}, gotOrigins)
	compatPolicy := compatPrepare.GetExternalIssuerChange().GetPreparePolicy()
	prepareIDP := &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId: compatPolicy.GetProviderId(), ExpectedEtag: compatPolicy.GetExpectedEtag(),
		IdempotencyKey: compatPrepare.GetExternalIssuerChange().GetIdempotencyKey(), TrustMode: compatPolicy.GetTrustMode(),
		SourceConfig: compatPolicy.GetSourceConfig(), AllowedAlgorithms: compatPolicy.GetAllowedAlgorithms(),
	}
	_, err = idpHandler.PreparePolicy(ownerACR2, prepareIDP)
	require.Equal(t, codes.AlreadyExists, status.Code(err), "omitting an inherited origin changes the policy")
	prepareIDP.TransportTrust = &iamv1.TransportTrust{Origins: []*iamv1.TransportTrustOrigin{
		{Origin: gotOrigins[0], Mode: iamv1.TransportTrustOrigin_SYSTEM},
		{Origin: gotOrigins[1], Mode: iamv1.TransportTrustOrigin_SYSTEM},
	}}
	explicitReplay, err := idpHandler.PreparePolicy(ownerACR2, prepareIDP)
	require.NoError(t, err)
	require.Equal(t, opCompatSys.GetId(), explicitReplay.GetId())

	// Legacy Account.Update(preparePolicy) attempting an unapproved discovery origin MUST fail InvalidArgument (no silent expansion).
	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w7-compat-expand-denied",
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        idpSys.GetId(),
					ExpectedEtag:      afterCompatSys.GetEtag(),
					TrustMode:         "OIDC_JWKS",
					SourceConfig:      map[string]string{"discovery_url": "https://rogue.compat.test/.well-known/openid-configuration"},
					AllowedAlgorithms: []string{"RS256"},
				},
			},
		},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "legacy Account.Update must not silently expand SYSTEM origins")

	// Legacy Account.Update(preparePolicy) attempting to drop separate SYSTEM origins by switching to PINNED MUST fail FailedPrecondition.
	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w7-compat-drop-sys-denied",
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        idpSys.GetId(),
					ExpectedEtag:      afterCompatSys.GetEtag(),
					TrustMode:         "PINNED",
					AllowedAlgorithms: []string{"EdDSA"},
					PinnedKeys:        []*iamv1.ExternalIssuerPublicKeyInput{{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1}},
				},
			},
		},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "legacy Account.Update must not silently drop separate SYSTEM origins")

	// An intervening command narrows the current origin set. Account replay
	// still uses the immutable version committed by the original operation.
	prepareIDP.ExpectedEtag = afterCompatSys.GetEtag()
	prepareIDP.IdempotencyKey = "w7-new-origin-revision"
	prepareIDP.TransportTrust = nil
	_, err = idpHandler.PreparePolicy(ownerACR2, prepareIDP)
	require.NoError(t, err)
	replayCompatSys, err := acctHandler.Update(ownerACR2, compatPrepare)
	require.NoError(t, err)
	require.Equal(t, opCompatSys.GetId(), replayCompatSys.GetId())
	rawCanonicalDigest, err := workloadfed.ComputeCommandDigest(workloadfed.ExternalIssuerCommandRequest{
		Kind: workloadfed.CommandPreparePolicy, AccountID: string(acc.ID),
		ProviderID: compatPolicy.GetProviderId(), ExpectedETag: compatPolicy.GetExpectedEtag(),
		Policy: workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModeOIDCJWKS, AllowedAlgorithms: compatPolicy.GetAllowedAlgorithms(),
			SourceConfig: map[string]any{"discovery_url": compatPolicy.GetSourceConfig()["discovery_url"]},
		},
	})
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kaname.external_issuer_command_idempotency SET request_digest = $1 WHERE operation_id = $2`, rawCanonicalDigest[:], opCompatSys.GetId())
	require.NoError(t, err)
	rawCanonicalReplay, err := acctHandler.Update(ownerACR2, compatPrepare)
	require.NoError(t, err)
	require.Equal(t, opCompatSys.GetId(), rawCanonicalReplay.GetId())
	oldAccountDigest, err := shared.PreviousFederationRequestDigest(compatPrepare.GetExternalIssuerChange(), workloadfed.CommandPreparePolicy, string(acc.ID), true)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kaname.external_issuer_command_idempotency SET request_digest = $1 WHERE operation_id = $2`, oldAccountDigest[:], opCompatSys.GetId())
	require.NoError(t, err)
	legacyDigestReplay, err := acctHandler.Update(ownerACR2, compatPrepare)
	require.NoError(t, err)
	require.Equal(t, opCompatSys.GetId(), legacyDigestReplay.GetId())
}
