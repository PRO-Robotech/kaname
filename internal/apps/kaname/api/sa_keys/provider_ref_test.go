// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package sa_keys

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type fakeProviderRefStore struct {
	mu           sync.Mutex
	bindings     map[string]workloadfed.SubjectBinding
	fences       map[string]workloadfed.SubjectFence
	quotaMax     int
	expectedDig  string
	revokeCalled bool
}

func newFakeProviderRefStore(quotaMax int) *fakeProviderRefStore {
	return &fakeProviderRefStore{
		bindings:    map[string]workloadfed.SubjectBinding{},
		fences:      map[string]workloadfed.SubjectFence{},
		quotaMax:    quotaMax,
		expectedDig: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
}

func (f *fakeProviderRefStore) IssueProviderRefBinding(_ context.Context, in kanamepg.IssueProviderRefBindingInput) (workloadfed.SubjectBinding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.PolicyDigest != f.expectedDig {
		return workloadfed.SubjectBinding{}, workloadfed.ErrPolicyDigestMismatch
	}
	if in.ReplacesKeyID != "" {
		old, ok := f.bindings[string(in.ReplacesKeyID)]
		if !ok || old.ProviderID != in.ProviderID || old.SvaID != string(in.SvaID) || old.Subject != in.Subject {
			return workloadfed.SubjectBinding{}, workloadfed.ErrReplacementMismatch
		}
		delete(f.bindings, string(in.ReplacesKeyID))
	} else if f.quotaMax > 0 && len(f.bindings) >= f.quotaMax {
		return workloadfed.SubjectBinding{}, iamerr.ErrQuotaExceeded
	}
	b := workloadfed.SubjectBinding{
		CredentialID:       string(in.CredentialID),
		ProviderID:         in.ProviderID,
		PolicyVersion:      in.PolicyVersion,
		PolicyDigest:       in.PolicyDigest,
		AccountID:          "acc0000000000000abcd",
		SvaID:              string(in.SvaID),
		Subject:            in.Subject,
		ProfileConstraints: in.Constraints,
		NotAfter:           in.NotAfter,
		ObjectRevision:     1,
		CreatedAt:          time.Now().UTC(),
	}
	f.bindings[b.CredentialID] = b
	return b, nil
}

func (f *fakeProviderRefStore) RevokeProviderRefBinding(_ context.Context, svaID domain.ServiceAccountID, credID domain.SAOAuthClientID, _ string, ret time.Duration) (workloadfed.SubjectFence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.bindings[string(credID)]
	if !ok || b.SvaID != string(svaID) {
		return workloadfed.SubjectFence{}, workloadfed.ErrUnknownBinding
	}
	delete(f.bindings, string(credID))
	f.revokeCalled = true
	now := time.Now().UTC()
	fence := workloadfed.SubjectFence{
		ProviderID:    b.ProviderID,
		Subject:       b.Subject,
		PreviousSvaID: string(svaID),
		MinIAT:        now,
		RetainUntil:   now.Add(ret),
		UpdatedAt:     now,
	}
	f.fences[b.ProviderID+"|"+b.Subject] = fence
	return fence, nil
}

func (f *fakeProviderRefStore) GetSubjectBindingsBySA(_ context.Context, svaID domain.ServiceAccountID) (map[string]workloadfed.SubjectBinding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]workloadfed.SubjectBinding)
	for id, b := range f.bindings {
		if b.SvaID == string(svaID) {
			out[id] = b
		}
	}
	return out, nil
}

func (f *fakeProviderRefStore) IsProviderRefCredential(_ context.Context, svaID domain.ServiceAccountID, credID domain.SAOAuthClientID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.bindings[string(credID)]
	return ok && b.SvaID == string(svaID), nil
}

type fakeGrantChecker struct {
	err error
}

func (g fakeGrantChecker) AuthorizeProviderRefIssue(context.Context, domain.Subject, domain.ServiceAccountID) error {
	return g.err
}

type listAwareSAClientRepo struct {
	stubSAClientRepo
	rows []domain.ServiceAccountOAuthClient
}

func (r *listAwareSAClientRepo) List(_ context.Context, _ domain.ServiceAccountID, _ string, _ int32) ([]domain.ServiceAccountOAuthClient, string, error) {
	return r.rows, "", nil
}

func TestSAKeyProviderRef_ValidationGrantQuotaReplaceListAndRevoke(t *testing.T) {
	const (
		svaID  = domain.ServiceAccountID("sva0000000000000001a")
		userID = "usr0000000000000ownr"
		acctID = domain.AccountID("acc0000000000000abcd")
	)
	ctx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "user", ID: userID})

	wfStore := newFakeProviderRefStore(1) // quota of 1 credential slot
	saRepo := &listAwareSAClientRepo{
		stubSAClientRepo: stubSAClientRepo{
			accountID:   acctID,
			ownerUserID: domain.UserID(userID),
		},
	}

	newOpsAndHandler := func(grantErr error) (*stubOpsRepo, *Handler) {
		ops := &stubOpsRepo{}
		issueUC := NewIssueSAKeyUseCase(saRepo, &stubTx{}, ops).
			WithOwnIssuance().
			WithWorkloadFederation(wfStore).
			WithProviderRefGrantChecker(fakeGrantChecker{err: grantErr})
		revokeUC := NewRevokeSAKeyUseCase(saRepo, &stubTx{}, ops).
			WithWorkloadFederation(wfStore)
		listUC := NewListSAKeysUseCase(saRepo).
			WithWorkloadFederation(wfStore)
		return ops, NewHandler(issueUC, revokeUC, listUC)
	}

	validRef := &iamv1.FederatedReference{
		ProviderId:    "wip_k8s1",
		PolicyVersion: 1,
		PolicyDigest:  wfStore.expectedDig,
		Subject:       "system:serviceaccount:prod:app",
		Constraints: &iamv1.FederatedReference_Kubernetes{
			Kubernetes: &iamv1.KubernetesConstraints{
				Namespace:          "prod",
				ServiceAccountName: "app",
			},
		},
	}

	// 1. Mixed trusted_subjects + federated_reference -> sync InvalidArgument.
	_, h := newOpsAndHandler(nil)
	_, err := h.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(svaID),
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{"https://api.kacho.internal"},
		TrustedSubjects: []*iamv1.TrustedSubject{{
			Issuer:         "https://x.example.com",
			SubjectPattern: "^sub$",
			PublicKeyPem:   "pem",
			KeyAlgorithm:   "EdDSA",
		}},
		FederatedReference: validRef,
	})
	if grpcstatus.Code(err) != codes.InvalidArgument {
		t.Fatalf("mixed trusted_subjects + federated_reference: got %v want InvalidArgument", err)
	}

	// 2. Empty audience -> sync InvalidArgument.
	_, err = h.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(svaID),
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		FederatedReference: validRef,
	})
	if grpcstatus.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty audience: got %v want InvalidArgument", err)
	}

	// 3. Insufficient Grant -> Operation fails with PermissionDenied.
	opsDeny, hDeny := newOpsAndHandler(iamerr.ErrPermissionDenied)
	_, err = hDeny.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(svaID),
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.kacho.internal"},
		FederatedReference: validRef,
	})
	if err != nil {
		t.Fatalf("unexpected sync err: %v", err)
	}
	waitForOp(t, opsDeny)
	if opsDeny.lastErr == nil || codes.Code(opsDeny.lastErr.GetCode()) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on Grant failure, got %v", opsDeny.lastErr)
	}

	// 4. Valid PROVIDER_REF issuance -> succeeds, empty secrets/PEM, metadata set.
	ops1, h1 := newOpsAndHandler(nil)
	_, err = h1.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(svaID),
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.kacho.internal"},
		FederatedReference: validRef,
	})
	if err != nil {
		t.Fatalf("valid Issue failed: %v", err)
	}
	waitForOp(t, ops1)
	if ops1.lastErr != nil || ops1.lastResp == nil {
		t.Fatalf("valid Issue op failed: err=%v", ops1.lastErr)
	}
	var resp1 iamv1.IssueSAKeyResponse
	if err := ops1.lastResp.UnmarshalTo(&resp1); err != nil {
		t.Fatal(err)
	}
	if resp1.GetPrivateKeyPem() != "" || resp1.GetSecret() != "" || resp1.GetClientSecret() != "" {
		t.Fatalf("PROVIDER_REF response leaked secret/PEM fields")
	}
	if resp1.GetKey().GetFederatedReference().GetProviderId() != "wip_k8s1" {
		t.Fatalf("missing federated_reference on response key: %+v", resp1.GetKey())
	}
	firstKeyID := domain.SAOAuthClientID(resp1.GetKeyId())

	// 5. SAKey.List enriches PROVIDER_REF row with FederatedReference metadata.
	saRepo.rows = []domain.ServiceAccountOAuthClient{{
		ID:             firstKeyID,
		SvaID:          svaID,
		CredentialKind: domain.CredentialKindFederated,
	}}
	listResp, err := h1.List(ctx, &iamv1.ListSAKeysRequest{ServiceAccountId: string(svaID)})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(listResp.GetKeys()) != 1 || listResp.GetKeys()[0].GetFederatedReference().GetSubject() != "system:serviceaccount:prod:app" {
		t.Fatalf("List missing federated_reference metadata: %+v", listResp.GetKeys())
	}

	// 6. Second issuance without replaces_key_id hits SA quota (quotaMax=1) -> ResourceExhausted.
	opsQuota, hQuota := newOpsAndHandler(nil)
	_, err = hQuota.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(svaID),
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:         []string{"https://api.kacho.internal"},
		FederatedReference: &iamv1.FederatedReference{
			ProviderId:    "wip_k8s1",
			PolicyVersion: 1,
			PolicyDigest:  wfStore.expectedDig,
			Subject:       "system:serviceaccount:prod:other",
		},
	})
	if err != nil {
		t.Fatalf("unexpected sync err: %v", err)
	}
	waitForOp(t, opsQuota)
	if opsQuota.lastErr == nil || codes.Code(opsQuota.lastErr.GetCode()) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on full quota, got %v", opsQuota.lastErr)
	}

	// 7. Atomic replacement via replaces_key_id succeeds even at full quota!
	opsRep, hRep := newOpsAndHandler(nil)
	_, err = hRep.Issue(ctx, &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(svaID),
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.kacho.internal"},
		FederatedReference: validRef,
		ReplacesKeyId:      string(firstKeyID),
	})
	if err != nil {
		t.Fatalf("replace Issue failed: %v", err)
	}
	waitForOp(t, opsRep)
	if opsRep.lastErr != nil || opsRep.lastResp == nil {
		t.Fatalf("replace Issue op failed: %v", opsRep.lastErr)
	}
	var respRep iamv1.IssueSAKeyResponse
	if err := opsRep.lastResp.UnmarshalTo(&respRep); err != nil {
		t.Fatal(err)
	}
	replacedKeyID := domain.SAOAuthClientID(respRep.GetKeyId())
	if replacedKeyID == firstKeyID {
		t.Fatalf("expected new key ID on replacement")
	}

	// 8. SAKey.Revoke delegates PROVIDER_REF revocation to WorkloadFederationStore (writing fence!).
	saRepo.getRow = domain.ServiceAccountOAuthClient{ID: replacedKeyID, SvaID: svaID}
	opsRev, hRev := newOpsAndHandler(nil)
	_, err = hRev.Revoke(ctx, &iamv1.RevokeSAKeyRequest{
		ServiceAccountId: string(svaID),
		KeyId:            string(replacedKeyID),
	})
	if err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	waitForOp(t, opsRev)
	if opsRev.lastErr != nil {
		t.Fatalf("Revoke op failed: %v", opsRev.lastErr)
	}
	if !wfStore.revokeCalled {
		t.Fatalf("expected RevokeProviderRefBinding to be called")
	}
	if _, hasFence := wfStore.fences["wip_k8s1|system:serviceaccount:prod:app"]; !hasFence {
		t.Fatalf("expected reassignment fence to be recorded on PROVIDER_REF revoke")
	}
}
