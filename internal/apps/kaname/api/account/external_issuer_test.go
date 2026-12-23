// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type fakeExternalIssuerStore struct {
	issuers  map[string]workloadfed.ExternalIssuer
	policies map[string][]workloadfed.IssuerPolicy
	keys     map[string][]workloadfed.IssuerKey
	revoked  map[string]bool
	bindings map[string]int64
}

func newFakeExternalIssuerStore() *fakeExternalIssuerStore {
	return &fakeExternalIssuerStore{
		issuers:  map[string]workloadfed.ExternalIssuer{},
		policies: map[string][]workloadfed.IssuerPolicy{},
		keys:     map[string][]workloadfed.IssuerKey{},
		revoked:  map[string]bool{},
		bindings: map[string]int64{},
	}
}

func (f *fakeExternalIssuerStore) ListExternalIssuers(_ context.Context, accountID, providerID string, pageSize int, _ string) ([]workloadfed.ExternalIssuerDetails, string, error) {
	var out []workloadfed.ExternalIssuerDetails
	for _, iss := range f.issuers {
		if iss.AccountID != accountID {
			continue
		}
		if providerID != "" && iss.ID != providerID {
			continue
		}
		out = append(out, workloadfed.ExternalIssuerDetails{
			Issuer:         iss,
			Policies:       f.policies[iss.ID],
			Keys:           f.keys[iss.ID],
			RevokedKeyIDs:  f.revoked,
			ActiveBindings: f.bindings[iss.ID],
		})
	}
	if pageSize > 0 && len(out) > pageSize {
		next := out[pageSize-1].Issuer.ID
		return out[:pageSize], next, nil
	}
	return out, "", nil
}

func (f *fakeExternalIssuerStore) CountNonRetiredIssuers(_ context.Context, accountID string) (int64, error) {
	var cnt int64
	for _, iss := range f.issuers {
		if iss.AccountID == accountID && iss.State != workloadfed.IssuerStateRetired {
			cnt++
		}
	}
	return cnt, nil
}

func (f *fakeExternalIssuerStore) CreateIssuerWithInitialKeys(_ context.Context, issuer workloadfed.ExternalIssuer, policy workloadfed.IssuerPolicy, initialKeys []workloadfed.IssuerKey, _ string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	now := time.Now().UTC()
	if issuer.ID == "" {
		issuer.ID = fmt.Sprintf("wip_test%d", len(f.issuers)+1)
	}
	issuer.AssertionAudience = "https://iam.kaname.internal/workload-federation/" + issuer.AccountID + "/" + issuer.ID
	issuer.State = workloadfed.IssuerStatePendingKeys
	issuer.ETag = "v1"
	issuer.ObjectRevision = 1
	issuer.CreatedAt = now
	issuer.UpdatedAt = now
	policy.ProviderID = issuer.ID
	policy.Version = 1
	policy.Digest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	policy.CreatedAt = now
	if len(initialKeys) > 0 {
		issuer.State = workloadfed.IssuerStateActive
		policy.ActiveGeneration = 1
		for i := range initialKeys {
			if initialKeys[i].ID == "" {
				initialKeys[i].ID = fmt.Sprintf("wik_test%d", i+1)
			}
			initialKeys[i].ProviderID = issuer.ID
			initialKeys[i].CreatedAt = now
		}
		f.keys[issuer.ID] = initialKeys
	}
	f.issuers[issuer.ID] = issuer
	f.policies[issuer.ID] = []workloadfed.IssuerPolicy{policy}
	return issuer, policy, nil
}

func (f *fakeExternalIssuerStore) PreparePolicyWithETag(_ context.Context, policy workloadfed.IssuerPolicy, expectedETag string, _ []workloadfed.IssuerKey, _ string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	iss, ok := f.issuers[policy.ProviderID]
	if !ok || iss.AccountID != policy.AccountID {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrUnknownProvider
	}
	if expectedETag != "" && iss.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrETagMismatch
	}
	iss.ObjectRevision++
	iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
	policy.Version = int64(len(f.policies[iss.ID]) + 1)
	policy.Digest = fmt.Sprintf("sha256:%064d", policy.Version)
	f.issuers[iss.ID] = iss
	f.policies[iss.ID] = append(f.policies[iss.ID], policy)
	return iss, policy, nil
}

func (f *fakeExternalIssuerStore) RevokeIssuerKeyWithETag(_ context.Context, providerID, accountID, keyID, reason, expectedETag, actor string, _ time.Duration) (workloadfed.ExternalIssuer, workloadfed.KeyRevocation, error) {
	iss, ok := f.issuers[providerID]
	if !ok || iss.AccountID != accountID {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrUnknownProvider
	}
	if expectedETag != "" && iss.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrETagMismatch
	}
	iss.ObjectRevision++
	iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
	f.issuers[providerID] = iss
	f.revoked[keyID] = true
	return iss, workloadfed.KeyRevocation{ID: "wkr_test1", ProviderID: providerID, KeyID: keyID, Reason: reason, RevokedBy: actor}, nil
}

func (f *fakeExternalIssuerStore) DisableIssuerWithETag(_ context.Context, providerID, accountID, expectedETag, _ string) (workloadfed.ExternalIssuer, error) {
	iss, ok := f.issuers[providerID]
	if !ok || iss.AccountID != accountID {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if expectedETag != "" && iss.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	iss.State = workloadfed.IssuerStateDisabled
	iss.ObjectRevision++
	iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
	f.issuers[providerID] = iss
	return iss, nil
}

func (f *fakeExternalIssuerStore) RetireIssuerWithETag(_ context.Context, providerID, accountID, expectedETag, _ string) (workloadfed.ExternalIssuer, error) {
	iss, ok := f.issuers[providerID]
	if !ok || iss.AccountID != accountID {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if expectedETag != "" && iss.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	if iss.State != workloadfed.IssuerStateDisabled || f.bindings[providerID] > 0 {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrRetirePrecondition
	}
	iss.State = workloadfed.IssuerStateRetired
	iss.ObjectRevision++
	iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
	f.issuers[providerID] = iss
	return iss, nil
}

func userCtxWithACR(userID, acr string) context.Context {
	p := operations.Principal{Type: "user", ID: userID}
	ctx := operations.WithPrincipal(context.Background(), p)
	ctx = grpcsrv.WithTrustedPrincipal(ctx, p, true)
	ctx = grpcsrv.WithTrustedACR(ctx, acr, true)
	return ctx
}

func TestAccountExternalIssuer_AuthZStepUpETagLifecycleAndDeleteGuard(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(edPub)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	fga := newStubFGA()
	fga.allow("user:"+authzEditorID, "editor", "account:"+authzAcctID)
	fga.allow("user:"+authzEditorID, "admin", "account:"+authzAcctID)
	fga.allow("user:"+authzOwnerID, "v_get", "account:"+authzAcctID)
	const sysAdminID = "usr0000000000000sadm"
	fga.allow("user:"+sysAdminID, "system_admin", "cluster:"+domain.ClusterSingletonID)

	acctRepo := &authzAcctRepo{ownerUserID: authzOwnerID}
	ops := newFakeOpsRepo()
	wfStore := newFakeExternalIssuerStore()

	updateUC := NewUpdateAccountUseCase(acctRepo, ops).
		WithRelationStore(fga, nil).
		WithWorkloadFederation(wfStore)
	getUC := NewGetAccountUseCase(acctRepo).
		WithRelationStore(fga).
		WithWorkloadFederation(wfStore)
	delUC := NewDeleteAccountUseCase(acctRepo, ops).
		WithWorkloadFederation(wfStore)
	handler := NewHandler(nil, updateUC, delUC, getUC, nil)

	createReq := &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Create{
				Create: &iamv1.CreateExternalIssuerCommand{
					Name:              "k8s-prod",
					Issuer:            "https://k8s-prod.internal",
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

	// 1. Machine principal MUST be refused with PermissionDenied (no ACR exemption).
	saCtx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "service_account", ID: "sva0000000000000001a"})
	_, err = handler.Update(saCtx, createReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// 2. Delegated editor/admin even with ACR2 MUST be refused with PermissionDenied.
	_, err = handler.Update(userCtxWithACR(authzEditorID, "2"), createReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// 3. Account owner with ACR1 MUST receive RFC 9470 step-up challenge for ACR2.
	_, err = handler.Update(userCtxWithACR(authzOwnerID, "1"), createReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	foundStepUp := false
	for _, det := range status.Convert(err).Details() {
		if pf, ok := det.(*errdetails.PreconditionFailure); ok {
			for _, v := range pf.GetViolations() {
				if v.GetType() == "authz.step_up" && v.GetSubject() == "acr_values:2" {
					foundStepUp = true
				}
			}
		}
	}
	require.True(t, foundStepUp, "expected authz.step_up acr_values:2 detail")

	// 4. Mixing external_issuer_change with another field MUST fail InvalidArgument.
	mixedReq := &iamv1.UpdateAccountRequest{
		AccountId:            authzAcctID,
		Name:                 "other-name",
		UpdateMask:           &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change", "name"}},
		ExternalIssuerChange: createReq.ExternalIssuerChange,
	}
	_, err = handler.Update(userCtxWithACR(authzOwnerID, "2"), mixedReq)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// 5. Account owner with ACR2 creates issuer -> completed Operation with ExternalIssuerChangeResult.
	op, err := handler.Update(userCtxWithACR(authzOwnerID, "2"), createReq)
	require.NoError(t, err)
	require.True(t, op.GetDone())
	var accResp iamv1.Account
	require.NoError(t, op.GetResponse().UnmarshalTo(&accResp))
	res := accResp.GetExternalIssuerChangeResult()
	require.NotNil(t, res)
	require.Equal(t, "ACTIVE", res.GetState())
	require.Equal(t, "v1", res.GetEtag())
	providerID := res.GetProviderId()

	// 6. Account.Get with include_external_issuers=true returns the issuer.
	gotAcct, err := handler.Get(userCtxWithACR(authzOwnerID, "1"), &iamv1.GetAccountRequest{
		AccountId:              authzAcctID,
		IncludeExternalIssuers: true,
	})
	require.NoError(t, err)
	require.NotNil(t, gotAcct.GetExternalIssuers())
	require.Len(t, gotAcct.GetExternalIssuers().GetItems(), 1)
	require.Equal(t, providerID, gotAcct.GetExternalIssuers().GetItems()[0].GetId())

	// 7. Cluster system_admin with ACR2 prepares policy v2 with matching ETag -> succeeds (v2).
	prepOp, err := handler.Update(userCtxWithACR(sysAdminID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        providerID,
					ExpectedEtag:      "v1",
					TrustMode:         "OIDC_JWKS",
					AllowedAlgorithms: []string{"EdDSA"},
					SourceConfig:      map[string]string{"discovery_url": "https://k8s-prod.internal/.well-known/openid-configuration"},
				},
			},
		},
	})
	require.NoError(t, err)
	var prepResp iamv1.Account
	require.NoError(t, prepOp.GetResponse().UnmarshalTo(&prepResp))
	require.Equal(t, "v2", prepResp.GetExternalIssuerChangeResult().GetEtag())
	require.Equal(t, int64(2), prepResp.GetExternalIssuerChangeResult().GetPolicyVersion())

	// 8. Stale ETag ("v1") fails with codes.Aborted.
	_, err = handler.Update(userCtxWithACR(authzOwnerID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Disable{
				Disable: &iamv1.DisableExternalIssuerCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v1",
				},
			},
		},
	})
	require.Equal(t, codes.Aborted, status.Code(err))

	// 9. Retire while still ACTIVE fails with FailedPrecondition.
	_, err = handler.Update(userCtxWithACR(authzOwnerID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Retire{
				Retire: &iamv1.RetireExternalIssuerCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v2",
				},
			},
		},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	// 10. Account.Delete while non-retired issuer exists fails with FailedPrecondition.
	_, err = handler.Delete(userCtxWithACR(authzOwnerID, "2"), &iamv1.DeleteAccountRequest{AccountId: authzAcctID})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	// 11. Revoke key (v2 -> v3), Disable (v3 -> v4), Retire (v4 -> v5).
	revOp, err := handler.Update(userCtxWithACR(authzOwnerID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_RevokeKey{
				RevokeKey: &iamv1.RevokeExternalIssuerKeyCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v2",
					KeyId:        "wik_test1",
					Reason:       "key compromised",
				},
			},
		},
	})
	require.NoError(t, err)
	var revResp iamv1.Account
	require.NoError(t, revOp.GetResponse().UnmarshalTo(&revResp))
	require.Equal(t, "v3", revResp.GetExternalIssuerChangeResult().GetEtag())
	require.Equal(t, "wik_test1", revResp.GetExternalIssuerChangeResult().GetRevokedKeyId())

	disOp, err := handler.Update(userCtxWithACR(authzOwnerID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Disable{
				Disable: &iamv1.DisableExternalIssuerCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v3",
				},
			},
		},
	})
	require.NoError(t, err)
	var disResp iamv1.Account
	require.NoError(t, disOp.GetResponse().UnmarshalTo(&disResp))
	require.Equal(t, "DISABLED", disResp.GetExternalIssuerChangeResult().GetState())
	require.Equal(t, "v4", disResp.GetExternalIssuerChangeResult().GetEtag())

	retOp, err := handler.Update(userCtxWithACR(authzOwnerID, "2"), &iamv1.UpdateAccountRequest{
		AccountId:  authzAcctID,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			Command: &iamv1.ExternalIssuerChange_Retire{
				Retire: &iamv1.RetireExternalIssuerCommand{
					ProviderId:   providerID,
					ExpectedEtag: "v4",
				},
			},
		},
	})
	require.NoError(t, err)
	var retResp iamv1.Account
	require.NoError(t, retOp.GetResponse().UnmarshalTo(&retResp))
	require.Equal(t, "RETIRED", retResp.GetExternalIssuerChangeResult().GetState())
}
