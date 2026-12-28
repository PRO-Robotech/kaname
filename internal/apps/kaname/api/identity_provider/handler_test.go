// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package identity_provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	gstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	testAcctA      = "acc00000000000000001"
	testOwnerA     = "usr0000000000000ownr"
	testEditorA    = "usr0000000000000edit"
	testViewerA    = "usr0000000000000view"
	testOtherUser  = "usr0000000000000othr"
	testSuperAdmin = "usr0000000000000sadm"
)

type fakeRelations struct {
	mu      sync.Mutex
	allowed map[string]bool
}

func newFakeRelations() *fakeRelations {
	return &fakeRelations{allowed: map[string]bool{}}
}

func (f *fakeRelations) allow(subject, rel, obj string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowed[subject+"#"+rel+"@"+obj] = true
}

func (f *fakeRelations) revoke(subject, rel, obj string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.allowed, subject+"#"+rel+"@"+obj)
}

func (f *fakeRelations) Check(_ context.Context, subject, rel, obj string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.allowed[subject+"#"+rel+"@"+obj], nil
}

func (f *fakeRelations) BatchCheckWithContext(_ context.Context, subject, rel string, objects []string, _ map[string]any) ([]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]bool, len(objects))
	for i, obj := range objects {
		out[i] = f.allowed[subject+"#"+rel+"@"+obj]
	}
	return out, nil
}

type fakeAccounts struct {
	owners map[domain.AccountID]domain.UserID
}

func (f *fakeAccounts) GetAccountOwner(_ context.Context, id domain.AccountID) (domain.UserID, error) {
	o, ok := f.owners[id]
	if !ok {
		return "", errors.New("not found")
	}
	return o, nil
}

type fakeFreshness struct {
	mu    sync.Mutex
	times map[domain.UserID]time.Time
}

func (f *fakeFreshness) LastPresentedAt(_ context.Context, id domain.UserID) (time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.times[id]
	return t, ok, nil
}

type fakeWebAuthn struct {
	enrolled map[domain.UserID]bool
}

func (f *fakeWebAuthn) AccessKeyEnrolled(_ context.Context, id domain.UserID) (bool, error) {
	return f.enrolled[id], nil
}

type fakeOps struct {
	mu  sync.Mutex
	ops map[string]*operations.Operation
}

func newFakeOps() *fakeOps {
	return &fakeOps{ops: map[string]*operations.Operation{}}
}

func (f *fakeOps) Create(_ context.Context, op operations.Operation) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := op
	f.ops[op.ID] = &cp
	return nil
}

func (f *fakeOps) CreateWithPrincipal(_ context.Context, op operations.Operation, _ operations.Principal) error {
	return f.Create(context.Background(), op)
}

func (f *fakeOps) Get(_ context.Context, id string) (*operations.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op, ok := f.ops[id]
	if !ok {
		return nil, errors.New("op not found")
	}
	cp := *op
	return &cp, nil
}

func (f *fakeOps) List(context.Context, operations.ListFilter) ([]operations.Operation, string, error) {
	return nil, "", nil
}

func (f *fakeOps) MarkDone(_ context.Context, id string, resp *anypb.Any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if op, ok := f.ops[id]; ok {
		op.Done = true
		op.Response = resp
	}
	return nil
}

func (f *fakeOps) MarkError(_ context.Context, id string, st *gstatus.Status) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if op, ok := f.ops[id]; ok {
		op.Done = true
		op.Error = st
	}
	return nil
}

func (f *fakeOps) Cancel(_ context.Context, _ string) error {
	return nil
}

type fakeIdPStore struct {
	mu           sync.Mutex
	issuers      map[string]workloadfed.ExternalIssuer
	policies     map[string][]workloadfed.IssuerPolicy
	snapshots    map[string]map[int64]workloadfed.PolicySnapshotMeta
	bindingsBySA map[string]map[string]int64
	idemp        map[string]struct {
		opID   string
		digest [32]byte
	}
	accountOwner   map[string]string
	beforeCommitFn func(req workloadfed.ExternalIssuerCommandRequest)
	ops            *fakeOps
}

func newFakeIdPStore() *fakeIdPStore {
	return &fakeIdPStore{
		issuers:      map[string]workloadfed.ExternalIssuer{},
		policies:     map[string][]workloadfed.IssuerPolicy{},
		snapshots:    map[string]map[int64]workloadfed.PolicySnapshotMeta{},
		bindingsBySA: map[string]map[string]int64{},
		idemp: map[string]struct {
			opID   string
			digest [32]byte
		}{},
		accountOwner: map[string]string{testAcctA: testOwnerA},
	}
}

func (s *fakeIdPStore) GetIdentityProviderByID(_ context.Context, providerID string) (workloadfed.ExternalIssuerDetails, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	iss, ok := s.issuers[providerID]
	if !ok {
		return workloadfed.ExternalIssuerDetails{}, workloadfed.ErrUnknownProvider
	}
	bySA := map[string]int64{}
	for k, v := range s.bindingsBySA[providerID] {
		bySA[k] = v
	}
	snaps := map[int64]workloadfed.PolicySnapshotMeta{}
	for k, v := range s.snapshots[providerID] {
		snaps[k] = v
	}
	return workloadfed.ExternalIssuerDetails{
		Issuer:             iss,
		Policies:           append([]workloadfed.IssuerPolicy(nil), s.policies[providerID]...),
		SnapshotsByVersion: snaps,
		ActiveBindingsBySA: bySA,
	}, nil
}

func (s *fakeIdPStore) ListIdentityProviders(_ context.Context, accountID string, purpose workloadfed.Purpose, pageSize int, pageToken string) ([]workloadfed.ExternalIssuerDetails, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, iss := range s.issuers {
		if iss.AccountID != accountID {
			continue
		}
		if purpose != "" && iss.Purpose != purpose {
			continue
		}
		if pageToken != "" && id <= pageToken {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]workloadfed.ExternalIssuerDetails, 0, len(ids))
	for _, id := range ids {
		bySA := map[string]int64{}
		for k, v := range s.bindingsBySA[id] {
			bySA[k] = v
		}
		snaps := map[int64]workloadfed.PolicySnapshotMeta{}
		for k, v := range s.snapshots[id] {
			snaps[k] = v
		}
		out = append(out, workloadfed.ExternalIssuerDetails{
			Issuer:             s.issuers[id],
			Policies:           append([]workloadfed.IssuerPolicy(nil), s.policies[id]...),
			SnapshotsByVersion: snaps,
			ActiveBindingsBySA: bySA,
		})
	}
	if pageSize > 0 && len(out) > pageSize {
		next := out[pageSize-1].Issuer.ID
		return out[:pageSize], next, nil
	}
	return out, "", nil
}

func (s *fakeIdPStore) LookupExternalIssuerCommandIdempotency(_ context.Context, accountID, actorUserID string, requestKey [32]byte) (string, [32]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := accountID + "|" + actorUserID + "|" + hex.EncodeToString(requestKey[:])
	rec, ok := s.idemp[k]
	if !ok {
		return "", [32]byte{}, false, nil
	}
	return rec.opID, rec.digest, true, nil
}

func (s *fakeIdPStore) ExecuteExternalIssuerCommandAtomic(
	ctx context.Context,
	req workloadfed.ExternalIssuerCommandRequest,
	buildResponse func(workloadfed.ExternalIssuerCommandOutcome) (string, []byte, error),
) (workloadfed.ExternalIssuerCommandOutcome, string, error) {
	if s.beforeCommitFn != nil {
		s.beforeCommitFn(req)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	owner := s.accountOwner[req.AccountID]
	isOwner := owner == req.ActorUserID
	if req.RequireOwnerOnly && !isOwner {
		return workloadfed.ExternalIssuerCommandOutcome{}, "", workloadfed.ErrAuthorityLost
	}
	if req.RequireOwnerOrSuperAdmin {
		if !isOwner && req.VerifyAuthorityInTx == nil {
			return workloadfed.ExternalIssuerCommandOutcome{}, "", workloadfed.ErrAuthorityLost
		}
		if req.VerifyAuthorityInTx != nil {
			if err := req.VerifyAuthorityInTx(ctx, isOwner); err != nil {
				return workloadfed.ExternalIssuerCommandOutcome{}, "", workloadfed.ErrAuthorityLost
			}
		}
	}
	if req.VerifyFreshnessInTx != nil {
		if err := req.VerifyFreshnessInTx(ctx); err != nil {
			return workloadfed.ExternalIssuerCommandOutcome{}, "", err
		}
	}

	if req.HasIdempotencyKey {
		k := req.AccountID + "|" + req.ActorUserID + "|" + hex.EncodeToString(req.RequestKey[:])
		if rec, ok := s.idemp[k]; ok {
			if rec.digest != req.RequestDigest {
				return workloadfed.ExternalIssuerCommandOutcome{}, "", workloadfed.ErrIdempotencyConflict
			}
			return workloadfed.ExternalIssuerCommandOutcome{}, rec.opID, nil
		}
	}

	now := time.Now().UTC()
	var out workloadfed.ExternalIssuerCommandOutcome
	switch req.Kind {
	case workloadfed.CommandCreateIssuer:
		iss := req.Issuer
		iss.ID = fmt.Sprintf("wip_test%02d", len(s.issuers)+1)
		iss.ETag = "v1"
		iss.ObjectRevision = 1
		iss.ConfigRevision = 1
		iss.TrustEpoch = 1
		iss.CreatedAt = now
		iss.UpdatedAt = now
		if iss.Purpose == workloadfed.PurposeHumanLogin {
			iss.State = workloadfed.IssuerStateDraft
			allowOutbound := iss.HumanProtocol == workloadfed.HumanProtocolOIDC || (iss.SAMLConfig != nil && iss.SAMLConfig.MetadataURL != "")
			defaultURL := ""
			if iss.OIDCConfig != nil {
				defaultURL = iss.OIDCConfig.DiscoveryURL
				if defaultURL == "" {
					defaultURL = iss.OIDCConfig.Issuer
				}
			} else if iss.SAMLConfig != nil {
				defaultURL = iss.SAMLConfig.MetadataURL
			}
			normTrust, err := workloadfed.NormalizeTransportTrust(iss.TransportTrust, defaultURL, allowOutbound)
			if err != nil {
				return out, "", err
			}
			iss.TransportTrust = normTrust
			s.issuers[iss.ID] = iss
			out = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:     iss.ID,
				AccountID:      iss.AccountID,
				Purpose:        iss.Purpose,
				State:          iss.State,
				ETag:           iss.ETag,
				ObjectRevision: iss.ObjectRevision,
				ConfigRevision: iss.ConfigRevision,
				TrustEpoch:     iss.TrustEpoch,
			}
		} else {
			iss.Purpose = workloadfed.PurposeWorkload
			iss.AssertionAudience = "https://iam.kaname.internal/workload-federation/" + iss.AccountID + "/" + iss.ID
			allowOutbound := req.Policy.TrustMode == workloadfed.TrustModeOIDCJWKS
			defaultURL := iss.Issuer
			if disc, _ := req.Policy.SourceConfig["discovery_url"].(string); disc != "" {
				defaultURL = disc
			}
			normTrust, err := workloadfed.NormalizeTransportTrust(req.Policy.TransportTrust, defaultURL, allowOutbound)
			if err != nil {
				return out, "", err
			}
			iss.TransportTrust = normTrust
			pol := req.Policy
			pol.ProviderID = iss.ID
			pol.Version = 1
			pol.TransportTrust = normTrust
			pol.CreatedAt = now
			digest, err := workloadfed.ComputePolicyDigest(workloadfed.PolicyDigestInput{
				Issuer:                   iss.Issuer,
				Profile:                  iss.Profile,
				AssertionAudience:        iss.AssertionAudience,
				TrustMode:                pol.TrustMode,
				SourceConfig:             pol.SourceConfig,
				TransportTrust:           pol.TransportTrust.DigestItems(),
				VerificationProfileID:    pol.VerificationProfileID,
				AllowedAlgorithms:        pol.AllowedAlgorithms,
				MaxJWTLifetimeSeconds:    pol.MaxJWTLifetimeSeconds,
				MaxAccessTokenTTLSeconds: pol.MaxAccessTokenTTLSeconds,
			})
			if err != nil {
				return out, "", err
			}
			pol.Digest = digest
			if len(req.InitialKeys) > 0 {
				iss.State = workloadfed.IssuerStateActive
				pol.ActiveGeneration = 1
				s.snapshots[iss.ID] = map[int64]workloadfed.PolicySnapshotMeta{
					1: {Generation: 1, ConfirmedAt: &now, KeyCount: len(req.InitialKeys)},
				}
			} else {
				iss.State = workloadfed.IssuerStatePendingKeys
			}
			s.issuers[iss.ID] = iss
			s.policies[iss.ID] = []workloadfed.IssuerPolicy{pol}
			out = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				AccountID:         iss.AccountID,
				Purpose:           iss.Purpose,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				ConfigRevision:    iss.ConfigRevision,
				TrustEpoch:        iss.TrustEpoch,
				AssertionAudience: iss.AssertionAudience,
				PolicyVersion:     pol.Version,
				PolicyDigest:      pol.Digest,
			}
		}

	case workloadfed.CommandPreparePolicy:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.Purpose != workloadfed.PurposeWorkload {
			return out, "", workloadfed.ErrPurposeMismatch
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		allowOutbound := req.Policy.TrustMode == workloadfed.TrustModeOIDCJWKS
		defaultURL := iss.Issuer
		if disc, _ := req.Policy.SourceConfig["discovery_url"].(string); disc != "" {
			defaultURL = disc
		}
		normTrust, err := workloadfed.NormalizeTransportTrust(req.Policy.TransportTrust, defaultURL, allowOutbound)
		if err != nil {
			return out, "", err
		}
		iss.ObjectRevision++
		iss.ConfigRevision++
		iss.TrustEpoch++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		iss.TransportTrust = normTrust
		pol := req.Policy
		pol.Version = int64(len(s.policies[iss.ID]) + 1)
		pol.TransportTrust = normTrust
		pol.Digest = fmt.Sprintf("sha256:%064d", pol.Version)
		pol.CreatedAt = now
		s.issuers[iss.ID] = iss
		s.policies[iss.ID] = append(s.policies[iss.ID], pol)
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			AccountID:         iss.AccountID,
			Purpose:           iss.Purpose,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			ConfigRevision:    iss.ConfigRevision,
			TrustEpoch:        iss.TrustEpoch,
			AssertionAudience: iss.AssertionAudience,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
		}

	case workloadfed.CommandRevokeKey:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.Purpose != workloadfed.PurposeWorkload {
			return out, "", workloadfed.ErrPurposeMismatch
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		iss.ObjectRevision++
		iss.TrustEpoch++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		s.issuers[iss.ID] = iss
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			AccountID:         iss.AccountID,
			Purpose:           iss.Purpose,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			ConfigRevision:    iss.ConfigRevision,
			TrustEpoch:        iss.TrustEpoch,
			AssertionAudience: iss.AssertionAudience,
			RevokedKeyID:      req.KeyID,
		}

	case workloadfed.CommandUpdateConfig:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.Purpose != workloadfed.PurposeHumanLogin {
			return out, "", workloadfed.ErrPurposeMismatch
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		allowOutbound := req.Issuer.HumanProtocol == workloadfed.HumanProtocolOIDC || (req.Issuer.SAMLConfig != nil && req.Issuer.SAMLConfig.MetadataURL != "")
		defaultURL := ""
		if req.Issuer.OIDCConfig != nil {
			defaultURL = req.Issuer.OIDCConfig.DiscoveryURL
			if defaultURL == "" {
				defaultURL = req.Issuer.OIDCConfig.Issuer
			}
		} else if req.Issuer.SAMLConfig != nil {
			defaultURL = req.Issuer.SAMLConfig.MetadataURL
		}
		normTrust, err := workloadfed.NormalizeTransportTrust(req.Issuer.TransportTrust, defaultURL, allowOutbound)
		if err != nil {
			return out, "", err
		}
		iss.OIDCConfig = req.Issuer.OIDCConfig
		iss.SAMLConfig = req.Issuer.SAMLConfig
		iss.TransportTrust = normTrust
		iss.ObjectRevision++
		iss.ConfigRevision++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		s.issuers[iss.ID] = iss
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:     iss.ID,
			AccountID:      iss.AccountID,
			Purpose:        iss.Purpose,
			State:          iss.State,
			ETag:           iss.ETag,
			ObjectRevision: iss.ObjectRevision,
			ConfigRevision: iss.ConfigRevision,
			TrustEpoch:     iss.TrustEpoch,
		}

	case workloadfed.CommandEnableIssuer:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.Purpose != workloadfed.PurposeHumanLogin {
			return out, "", workloadfed.ErrPurposeMismatch
		}
		if !req.HumanLoginRuntimeEnabled {
			return out, "", workloadfed.ErrHumanLoginDisabled
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		iss.State = workloadfed.IssuerStateEnabled
		iss.ObjectRevision++
		iss.TrustEpoch++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		s.issuers[iss.ID] = iss
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:     iss.ID,
			AccountID:      iss.AccountID,
			Purpose:        iss.Purpose,
			State:          iss.State,
			ETag:           iss.ETag,
			ObjectRevision: iss.ObjectRevision,
			ConfigRevision: iss.ConfigRevision,
			TrustEpoch:     iss.TrustEpoch,
		}

	case workloadfed.CommandDisableIssuer:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		iss.State = workloadfed.IssuerStateDisabled
		iss.ObjectRevision++
		iss.TrustEpoch++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		s.issuers[iss.ID] = iss
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			AccountID:         iss.AccountID,
			Purpose:           iss.Purpose,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			ConfigRevision:    iss.ConfigRevision,
			TrustEpoch:        iss.TrustEpoch,
			AssertionAudience: iss.AssertionAudience,
		}

	case workloadfed.CommandRetireIssuer:
		iss, ok := s.issuers[req.ProviderID]
		if !ok {
			return out, "", workloadfed.ErrUnknownProvider
		}
		if iss.ETag != req.ExpectedETag {
			return out, "", workloadfed.ErrETagMismatch
		}
		if iss.State != workloadfed.IssuerStateDisabled {
			return out, "", workloadfed.ErrRetirePrecondition
		}
		iss.State = workloadfed.IssuerStateRetired
		iss.ObjectRevision++
		iss.TrustEpoch++
		iss.ETag = fmt.Sprintf("v%d", iss.ObjectRevision)
		s.issuers[iss.ID] = iss
		out = workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			AccountID:         iss.AccountID,
			Purpose:           iss.Purpose,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			ConfigRevision:    iss.ConfigRevision,
			TrustEpoch:        iss.TrustEpoch,
			AssertionAudience: iss.AssertionAudience,
		}
	}

	respType, respData, err := buildResponse(out)
	if err != nil {
		return out, "", err
	}
	if s.ops != nil {
		_ = s.ops.MarkDone(ctx, req.OperationID, &anypb.Any{TypeUrl: respType, Value: respData})
	}
	if req.HasIdempotencyKey {
		k := req.AccountID + "|" + req.ActorUserID + "|" + hex.EncodeToString(req.RequestKey[:])
		s.idemp[k] = struct {
			opID   string
			digest [32]byte
		}{opID: req.OperationID, digest: req.RequestDigest}
	}
	return out, "", nil
}

func (s *fakeIdPStore) SaveProviderTestResult(_ context.Context, providerID, _, _ string, summary workloadfed.TestSummary) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iss, ok := s.issuers[providerID]
	if !ok {
		return workloadfed.ErrUnknownProvider
	}
	cp := summary
	iss.LastTestResult = &cp
	s.issuers[providerID] = iss
	return nil
}

func userCtx(userID, acr, sessionID string) context.Context {
	p := operations.Principal{Type: "user", ID: userID}
	ctx := operations.WithPrincipal(context.Background(), p)
	ctx = grpcsrv.WithTrustedPrincipal(ctx, p, true)
	ctx = grpcsrv.WithTrustedACR(ctx, acr, true)
	if sessionID != "" {
		ctx = callerorigin.WithSessionID(ctx, sessionID)
	}
	return edgecredential.From(metadata.NewIncomingContext(ctx, metadata.MD{}))
}

func generateTestEd25519PEM(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestIdentityProvider_AllRPCsDualPurposeAuthZFreshnessAndIsolation(t *testing.T) {
	now := time.Now().UTC()
	rels := newFakeRelations()
	rels.allow("user:"+testOwnerA, "v_get", "account:"+testAcctA)
	rels.allow("user:"+testOwnerA, "v_update", "account:"+testAcctA)
	rels.allow("user:"+testEditorA, "v_get", "account:"+testAcctA)
	rels.allow("user:"+testEditorA, "v_update", "account:"+testAcctA)
	rels.allow("user:"+testViewerA, "v_get", "account:"+testAcctA)
	rels.allow("user:"+testViewerA, "v_list", "iam_service_account:sva_vis")
	rels.allow("user:"+testSuperAdmin, "system_admin", "cluster:"+domain.ClusterSingletonID)

	fresh := &fakeFreshness{times: map[domain.UserID]time.Time{
		domain.UserID(testOwnerA):     now.Add(-2 * time.Minute),
		domain.UserID(testSuperAdmin): now.Add(-2 * time.Minute),
		domain.UserID(testEditorA):    now.Add(-2 * time.Minute),
	}}
	webAuthn := &fakeWebAuthn{enrolled: map[domain.UserID]bool{
		domain.UserID(testOwnerA): true,
	}}
	store := newFakeIdPStore()
	ops := newFakeOps()
	store.ops = ops

	h := NewHandler(Config{
		Store:                    store,
		Accounts:                 &fakeAccounts{owners: map[domain.AccountID]domain.UserID{domain.AccountID(testAcctA): domain.UserID(testOwnerA)}},
		OpsRepo:                  ops,
		Relations:                rels,
		Freshness:                fresh,
		FreshnessWindow:          15 * time.Minute,
		WebAuthn:                 webAuthn,
		PublicBaseURL:            "https://iam.example.internal",
		HumanLoginRuntimeEnabled: false,
		Now:                      func() time.Time { return now },
	})

	pubPEM := generateTestEd25519PEM(t)
	sharedIssuer := "https://idp.corp.internal"

	createWorkloadReq := &iamv1.CreateIdentityProviderRequest{
		AccountId:      testAcctA,
		Name:           "corp-workload",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "create-wl-1",
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:                sharedIssuer,
				Profile:               "KUBERNETES",
				TrustMode:             "PINNED",
				AllowedAlgorithms:     []string{"EdDSA"},
				VerificationProfileId: "k8s-strict",
				PinnedKeys: []*iamv1.IdentityProviderPublicKeyInput{{
					Kid:          "k1",
					Algorithm:    "EdDSA",
					PublicKeyPem: pubPEM,
				}},
			},
		},
	}

	// 1. Missing purpose or wrong config branch refused synchronously.
	_, err := h.Create(userCtx(testOwnerA, "2", "s1"), &iamv1.CreateIdentityProviderRequest{
		AccountId: testAcctA, Name: "bad-purpose",
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = h.Create(userCtx(testOwnerA, "2", "s1"), &iamv1.CreateIdentityProviderRequest{
		AccountId: testAcctA, Name: "mismatch-branch", Purpose: iamv1.IdentityProvider_WORKLOAD,
		Config: &iamv1.CreateIdentityProviderRequest_Oidc{Oidc: &iamv1.OidcIdentityProviderConfig{Issuer: sharedIssuer, ClientId: "cid"}},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// 2. Machine principal, delegated editor, ACR1 owner, and stale ACR2 owner are ALL refused.
	saCtx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "service_account", ID: "sva00000000000000001"})
	_, err = h.Create(saCtx, createWorkloadReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = h.Create(userCtx(testEditorA, "2", "s-ed"), createWorkloadReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = h.Create(userCtx(testOwnerA, "1", "s1"), createWorkloadReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	fresh.times[domain.UserID(testOwnerA)] = now.Add(-30 * time.Minute)
	_, err = h.Create(userCtx(testOwnerA, "2", "s1"), createWorkloadReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	foundNotFresh := false
	for _, det := range status.Convert(err).Details() {
		if ei, ok := det.(*errdetails.ErrorInfo); ok && ei.GetReason() == "SESSION_NOT_FRESH" {
			foundNotFresh = true
		}
	}
	require.True(t, foundNotFresh, "stale session must carry SESSION_NOT_FRESH detail")
	fresh.times[domain.UserID(testOwnerA)] = now.Add(-2 * time.Minute)

	// 3. Owner with fresh ACR2 creates WORKLOAD provider; idempotent replay returns same Operation.
	wlOp, err := h.Create(userCtx(testOwnerA, "2", "s1"), createWorkloadReq)
	require.NoError(t, err)
	require.True(t, wlOp.GetDone())
	var wlPB iamv1.IdentityProvider
	require.NoError(t, wlOp.GetResponse().UnmarshalTo(&wlPB))
	require.Equal(t, iamv1.IdentityProvider_WORKLOAD, wlPB.GetPurpose())
	require.Equal(t, iamv1.IdentityProvider_ACTIVE, wlPB.GetState())
	require.Equal(t, iamv1.IdentityProvider_READY, wlPB.GetReadiness())
	require.NotEmpty(t, wlPB.GetWorkload().GetAssertionAudience())
	wlID := wlPB.GetId()

	wlReplay, err := h.Create(userCtx(testOwnerA, "2", "s1"), createWorkloadReq)
	require.NoError(t, err)
	require.Equal(t, wlOp.GetId(), wlReplay.GetId())

	// 4. Same issuer registered as HUMAN_LOGIN in SAME account:
	//    - super_admin is refused (HUMAN_LOGIN is owner-only!)
	//    - owner with ACR2 only is refused (requires ACR3 + WebAuthn)
	//    - owner without WebAuthn key is refused
	createHumanReq := &iamv1.CreateIdentityProviderRequest{
		AccountId:      testAcctA,
		Name:           "corp-human-oidc",
		Purpose:        iamv1.IdentityProvider_HUMAN_LOGIN,
		IdempotencyKey: "k-create-hm-1",
		Config: &iamv1.CreateIdentityProviderRequest_Oidc{
			Oidc: &iamv1.OidcIdentityProviderConfig{
				Issuer:          sharedIssuer,
				ClientId:        "kaname-web",
				ClientSecretRef: "vault://kv/corp-oidc",
				Scopes:          []string{"openid", "profile", "email"},
			},
		},
	}
	_, err = h.Create(userCtx(testSuperAdmin, "3", "s-adm"), createHumanReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = h.Create(userCtx(testOwnerA, "2", "s1"), createHumanReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	webAuthn.enrolled[domain.UserID(testOwnerA)] = false
	_, err = h.Create(userCtx(testOwnerA, "3", "s1"), createHumanReq)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	webAuthn.enrolled[domain.UserID(testOwnerA)] = true

	// Owner with fresh ACR3 + WebAuthn creates HUMAN_LOGIN in DRAFT state.
	hmOp, err := h.Create(userCtx(testOwnerA, "3", "s1"), createHumanReq)
	require.NoError(t, err)
	var hmPB iamv1.IdentityProvider
	require.NoError(t, hmOp.GetResponse().UnmarshalTo(&hmPB))
	require.Equal(t, iamv1.IdentityProvider_HUMAN_LOGIN, hmPB.GetPurpose())
	require.Equal(t, iamv1.IdentityProvider_DRAFT, hmPB.GetState())
	require.Equal(t, iamv1.IdentityProvider_NOT_READY, hmPB.GetReadiness())
	require.Contains(t, hmPB.GetOidc().GetRedirectUri(), "/iam/v1/auth/federation/oidc/"+hmPB.GetId()+"/callback")
	hmID := hmPB.GetId()

	// 5. Cross-purpose commands fail closed (FailedPrecondition).
	_, err = h.PreparePolicy(userCtx(testOwnerA, "2", "s1"), &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId: hmID, ExpectedEtag: hmPB.GetEtag(), IdempotencyKey: "k-xp-pp-1", TrustMode: "OIDC_JWKS", AllowedAlgorithms: []string{"RS256"},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = h.RevokeKey(userCtx(testOwnerA, "2", "s1"), &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId: hmID, ExpectedEtag: hmPB.GetEtag(), IdempotencyKey: "k-xp-rk-1", KeyId: "wik_1",
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = h.UpdateConfig(userCtx(testOwnerA, "3", "s1"), &iamv1.UpdateIdentityProviderConfigRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(), IdempotencyKey: "k-xp-uc-1",
		Config: &iamv1.UpdateIdentityProviderConfigRequest_Oidc{Oidc: &iamv1.OidcIdentityProviderConfig{Issuer: sharedIssuer, ClientId: "x"}},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	// 6. HUMAN_LOGIN :updateConfig increments config_revision, and :enable MUST fail closed while kaname#1194 runtime is off!
	updOp, err := h.UpdateConfig(userCtx(testOwnerA, "3", "s1"), &iamv1.UpdateIdentityProviderConfigRequest{
		ProviderId: hmID, ExpectedEtag: hmPB.GetEtag(), IdempotencyKey: "k-hm-uc-1",
		Config: &iamv1.UpdateIdentityProviderConfigRequest_Oidc{
			Oidc: &iamv1.OidcIdentityProviderConfig{Issuer: sharedIssuer, ClientId: "kaname-web-v2", ClientSecretRef: "vault://kv/v2"},
		},
	})
	require.NoError(t, err)
	var hmV2 iamv1.IdentityProvider
	require.NoError(t, updOp.GetResponse().UnmarshalTo(&hmV2))
	require.Equal(t, int64(2), hmV2.GetConfigRevision())

	_, err = h.Enable(userCtx(testOwnerA, "3", "s1"), &iamv1.EnableIdentityProviderRequest{
		ProviderId: hmID, ExpectedEtag: hmV2.GetEtag(), IdempotencyKey: "k-hm-en-1",
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), ":enable must fail closed while kaname#1194 runtime is disabled")

	// 7. Protected-write authority loss right before commit aborts mutation cleanly.
	store.beforeCommitFn = func(_ workloadfed.ExternalIssuerCommandRequest) {
		rels.revoke("user:"+testSuperAdmin, "system_admin", "cluster:"+domain.ClusterSingletonID)
	}
	_, err = h.PreparePolicy(userCtx(testSuperAdmin, "2", "s-adm"), &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(), IdempotencyKey: "k-loss-pp-1", TrustMode: "OIDC_JWKS", AllowedAlgorithms: []string{"EdDSA"},
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	store.beforeCommitFn = nil
	rels.allow("user:"+testSuperAdmin, "system_admin", "cluster:"+domain.ClusterSingletonID)

	// 8. List/Get filtering by purpose, SAKey.List binding visibility narrowing, and bound pagination cursor.
	store.bindingsBySA[wlID] = map[string]int64{"sva_vis": 2, "sva_hidden": 5}
	listWL, err := h.List(userCtx(testViewerA, "1", "s-view"), &iamv1.ListIdentityProvidersRequest{
		AccountId: testAcctA, Purpose: iamv1.IdentityProvider_WORKLOAD,
	})
	require.NoError(t, err)
	require.Len(t, listWL.GetIdentityProviders(), 1)
	require.Equal(t, wlID, listWL.GetIdentityProviders()[0].GetId())
	require.Equal(t, int64(2), listWL.GetIdentityProviders()[0].GetWorkload().GetActiveBindingsCount(), "hidden SA bindings must not leak in List")

	gotWL, err := h.Get(userCtx(testViewerA, "1", "s-view"), &iamv1.GetIdentityProviderRequest{ProviderId: wlID})
	require.NoError(t, err)
	require.Equal(t, int64(2), gotWL.GetWorkload().GetActiveBindingsCount(), "hidden SA bindings must not leak in Get")

	listPage1, err := h.List(userCtx(testViewerA, "1", "s-view"), &iamv1.ListIdentityProvidersRequest{
		AccountId: testAcctA, PageSize: 1,
	})
	require.NoError(t, err)
	require.Len(t, listPage1.GetIdentityProviders(), 1)
	require.NotEmpty(t, listPage1.GetNextPageToken())

	// Replaying cursor under different session or purpose filter fails InvalidArgument.
	_, err = h.List(userCtx(testViewerA, "1", "s-other"), &iamv1.ListIdentityProvidersRequest{
		AccountId: testAcctA, PageSize: 1, PageToken: listPage1.GetNextPageToken(),
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = h.List(userCtx(testViewerA, "1", "s-view"), &iamv1.ListIdentityProvidersRequest{
		AccountId: testAcctA, PageSize: 1, Purpose: iamv1.IdentityProvider_WORKLOAD, PageToken: listPage1.GetNextPageToken(),
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// Get unknown provider returns PermissionDenied (no cross-account existence leak).
	_, err = h.Get(userCtx(testViewerA, "1", "s-view"), &iamv1.GetIdentityProviderRequest{ProviderId: "wip_nonexistent"})
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// 9. Test, PreparePolicy, RevokeKey, Disable, Retire full lifecycle on WORKLOAD
	//    with mandatory idempotency_key and expected_etag (empty key MUST fail InvalidArgument).
	testResp, err := h.Test(userCtx(testOwnerA, "2", "s1"), &iamv1.TestIdentityProviderRequest{ProviderId: wlID, PolicyVersion: 1})
	require.NoError(t, err)
	require.True(t, testResp.GetPassed())
	require.Equal(t, "PASSED", testResp.GetKeysCheck().GetStatus())
	require.Equal(t, "NOT_RUN", testResp.GetEndToEndCheck().GetStatus())

	_, err = h.PreparePolicy(userCtx(testSuperAdmin, "2", "s-adm"), &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(), TrustMode: "OIDC_JWKS", AllowedAlgorithms: []string{"EdDSA"},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must be rejected on PreparePolicy")

	_, err = h.RevokeKey(userCtx(testOwnerA, "2", "s1"), &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(), KeyId: "wik_1", Reason: "rotated",
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must be rejected on RevokeKey")

	_, err = h.Disable(userCtx(testOwnerA, "2", "s1"), &iamv1.DisableIdentityProviderRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(),
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must be rejected on Disable")

	_, err = h.Retire(userCtx(testOwnerA, "2", "s1"), &iamv1.RetireIdentityProviderRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(),
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "empty idempotency_key must be rejected on Retire")

	prepOp, err := h.PreparePolicy(userCtx(testSuperAdmin, "2", "s-adm"), &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId: wlID, ExpectedEtag: wlPB.GetEtag(), IdempotencyKey: "k-wl-pp-2", TrustMode: "OIDC_JWKS", AllowedAlgorithms: []string{"EdDSA"},
		SourceConfig: map[string]string{"discovery_url": sharedIssuer + "/.well-known/openid-configuration"},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{Origin: sharedIssuer, Mode: iamv1.TransportTrustOrigin_SYSTEM}},
		},
	})
	require.NoError(t, err)
	var wlV2 iamv1.IdentityProvider
	require.NoError(t, prepOp.GetResponse().UnmarshalTo(&wlV2))
	require.Equal(t, "v2", wlV2.GetEtag())

	// Owner with SAKey.List only on sva_vis (NOT sva_hidden) MUST see filtered count=2 in immediate Operation response!
	rels.allow("user:"+testOwnerA, "v_list", "iam_service_account:sva_vis")
	revOp, err := h.RevokeKey(userCtx(testOwnerA, "2", "s1"), &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId: wlID, ExpectedEtag: wlV2.GetEtag(), IdempotencyKey: "k-wl-rk-3", KeyId: "wik_1", Reason: "rotated",
	})
	require.NoError(t, err)
	var wlV3 iamv1.IdentityProvider
	require.NoError(t, revOp.GetResponse().UnmarshalTo(&wlV3))
	require.Equal(t, int64(2), wlV3.GetWorkload().GetActiveBindingsCount(), "immediate Operation response must not leak hidden SA bindings")

	// Dropping SAKey.List drops Get/List to 0; idempotent replay & Operation.Get never leak stale hidden counts.
	rels.revoke("user:"+testOwnerA, "v_list", "iam_service_account:sva_vis")
	gotOwnerAfterDrop, err := h.Get(userCtx(testOwnerA, "2", "s1"), &iamv1.GetIdentityProviderRequest{ProviderId: wlID})
	require.NoError(t, err)
	require.Equal(t, int64(0), gotOwnerAfterDrop.GetWorkload().GetActiveBindingsCount())

	revReplay, err := h.RevokeKey(userCtx(testOwnerA, "2", "s1"), &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId: wlID, ExpectedEtag: wlV2.GetEtag(), IdempotencyKey: "k-wl-rk-3", KeyId: "wik_1", Reason: "rotated",
	})
	require.NoError(t, err)
	require.Equal(t, revOp.GetId(), revReplay.GetId())
	var revReplayPB iamv1.IdentityProvider
	require.NoError(t, revReplay.GetResponse().UnmarshalTo(&revReplayPB))
	require.Equal(t, int64(0), revReplayPB.GetWorkload().GetActiveBindingsCount(), "replayed Operation must not leak hidden SA bindings after authority change")

	// Modified command under same idempotency_key MUST fail AlreadyExists.
	_, err = h.RevokeKey(userCtx(testOwnerA, "2", "s1"), &iamv1.RevokeIdentityProviderKeyRequest{
		ProviderId: wlID, ExpectedEtag: wlV2.GetEtag(), IdempotencyKey: "k-wl-rk-3", KeyId: "wik_1", Reason: "modified-reason",
	})
	require.Equal(t, codes.AlreadyExists, status.Code(err))

	disOp, err := h.Disable(userCtx(testOwnerA, "2", "s1"), &iamv1.DisableIdentityProviderRequest{
		ProviderId: wlID, ExpectedEtag: wlV3.GetEtag(), IdempotencyKey: "k-wl-dis-4",
	})
	require.NoError(t, err)
	var wlV4 iamv1.IdentityProvider
	require.NoError(t, disOp.GetResponse().UnmarshalTo(&wlV4))
	require.Equal(t, iamv1.IdentityProvider_DISABLED, wlV4.GetState())

	retOp, err := h.Retire(userCtx(testOwnerA, "2", "s1"), &iamv1.RetireIdentityProviderRequest{
		ProviderId: wlID, ExpectedEtag: wlV4.GetEtag(), IdempotencyKey: "k-wl-ret-5",
	})
	require.NoError(t, err)
	var wlV5 iamv1.IdentityProvider
	require.NoError(t, retOp.GetResponse().UnmarshalTo(&wlV5))
	require.Equal(t, iamv1.IdentityProvider_RETIRED, wlV5.GetState())
}

func TestIdentityProvider_TestProbeCustomCAAndUnapprovedOrigin(t *testing.T) {
	// Generate private CA + leaf cert for idp.probe.internal (no loopback network required).
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Probe CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	caSum := sha256.Sum256(caDER)
	caThumb := hex.EncodeToString(caSum[:])

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "idp.probe.internal"},
		DNSNames:  []string{"idp.probe.internal"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	jwksJSON, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(edPub),
		}},
	})
	discJSON, _ := json.Marshal(map[string]any{
		"issuer":   "https://idp.probe.internal",
		"jwks_uri": "https://idp.probe.internal/jwks.json",
	})
	const samlEntityID = "urn:example:saml:idp"
	const samlDescriptor = `<md:EntityDescriptor xmlns:md="` + samlMetadataNamespace + `" entityID="` + samlEntityID + `"/>`

	// In-memory TLS HTTP server over buffered pipes (zero port binding).
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/valid-saml":
				_, _ = io.WriteString(w, samlDescriptor)
			case "/invalid-saml":
				_, _ = io.WriteString(w, `not an XML EntityDescriptor`)
			case "/jwks.json":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jwksJSON)
			default:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(discJSON)
			}
		}),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCert}},
		ReadHeaderTimeout: 5 * time.Second,
	}
	ln := newChanListener()
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = ln.Close(); _ = srv.Close() })

	rels := newFakeRelations()
	rels.allow("user:"+testOwnerA, "v_update", "account:"+testAcctA)
	rels.allow("user:"+testOwnerA, "v_get", "account:"+testAcctA)
	store := newFakeIdPStore()
	ops := newFakeOps()
	store.ops = ops
	h := NewHandler(Config{
		Store:            store,
		Accounts:         &fakeAccounts{owners: map[domain.AccountID]domain.UserID{domain.AccountID(testAcctA): domain.UserID(testOwnerA)}},
		OpsRepo:          ops,
		Relations:        rels,
		ProbeDialContext: ln.dialContext,
		Now:              func() time.Time { return now },
	})

	// Create WORKLOAD OIDC_JWKS with CUSTOM_CA.
	op, err := h.Create(userCtx(testOwnerA, "2", "s1"), &iamv1.CreateIdentityProviderRequest{
		AccountId:      testAcctA,
		Name:           "oidc-custom-ca",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "k-oidc-custom-ca-1",
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://idp.probe.internal",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{caPEM},
			}},
		},
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:            "https://idp.probe.internal",
				Profile:           "KUBERNETES",
				TrustMode:         "OIDC_JWKS",
				AllowedAlgorithms: []string{"EdDSA"},
				SourceConfig:      map[string]string{"discovery_url": "https://idp.probe.internal/.well-known/openid-configuration"},
			},
		},
	})
	require.NoError(t, err)
	var created iamv1.IdentityProvider
	require.NoError(t, op.GetResponse().UnmarshalTo(&created))

	res, err := h.Test(userCtx(testOwnerA, "2", "s1"), &iamv1.TestIdentityProviderRequest{ProviderId: created.GetId()})
	require.NoError(t, err)
	require.True(t, res.GetPassed())
	require.Equal(t, "PASSED", res.GetTlsCheck().GetStatus())
	require.Contains(t, res.GetTlsCheck().GetVerifiedCaThumbprintsSha256(), caThumb)
	require.Equal(t, "PASSED", res.GetMetadataCheck().GetStatus())
	require.Equal(t, "PASSED", res.GetKeysCheck().GetStatus())
	require.Equal(t, int32(1), res.GetKeysCheck().GetKeyCount())
	require.Equal(t, "NOT_RUN", res.GetEndToEndCheck().GetStatus(), "OIDC_JWKS :test must report NOT_RUN for endToEndCheck without live exchange")

	// Even after local keyset snapshot becomes READY, readiness stays in keysCheck and endToEndCheck stays NOT_RUN!
	st := store.issuers[created.GetId()]
	st.State = workloadfed.IssuerStateActive
	store.issuers[created.GetId()] = st
	pols := store.policies[created.GetId()]
	pols[0].ActiveGeneration = 1
	store.policies[created.GetId()] = pols
	store.snapshots[created.GetId()] = map[int64]workloadfed.PolicySnapshotMeta{
		1: {Generation: 1, KeyCount: 1, ConfirmedAt: &now},
	}
	resReady, err := h.Test(userCtx(testOwnerA, "2", "s1"), &iamv1.TestIdentityProviderRequest{ProviderId: created.GetId(), PolicyVersion: 1})
	require.NoError(t, err)
	require.True(t, resReady.GetPassed())
	require.Equal(t, "PASSED", resReady.GetKeysCheck().GetStatus())
	require.Equal(t, "JWKS_AND_SNAPSHOT_READY", resReady.GetKeysCheck().GetCode())
	require.Equal(t, int32(1), resReady.GetKeysCheck().GetKeyCount())
	require.Equal(t, "NOT_RUN", resReady.GetEndToEndCheck().GetStatus(), "confirmed snapshot must NOT mark endToEndCheck PASSED without real exchange and project call")

	for _, tc := range []struct {
		name, path, entityID, tls, metadata, keys string
	}{
		{"valid", "/valid-saml", samlEntityID, "PASSED", "PASSED", "NOT_RUN"},
		{"invalid", "/invalid-saml", samlEntityID, "PASSED", "FAILED", "SKIPPED"},
		{"wrong-entity", "/valid-saml", samlEntityID + ":wrong", "PASSED", "FAILED", "SKIPPED"},
		{"unresolved-reference", "", samlEntityID, "NOT_APPLICABLE", "NOT_RUN", "NOT_RUN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &iamv1.SamlIdentityProviderConfig{EntityId: tc.entityID}
			req := &iamv1.CreateIdentityProviderRequest{
				AccountId: testAcctA, Name: "saml-" + tc.name, Purpose: iamv1.IdentityProvider_HUMAN_LOGIN,
				IdempotencyKey: "saml-" + tc.name, Config: &iamv1.CreateIdentityProviderRequest_Saml{Saml: config},
			}
			if tc.path == "" {
				config.MetadataRef = "vault://saml/metadata"
			} else {
				config.MetadataUrl = "https://idp.probe.internal" + tc.path
				req.TransportTrust = &iamv1.TransportTrust{Origins: []*iamv1.TransportTrustOrigin{{
					Origin: "https://idp.probe.internal", Mode: iamv1.TransportTrustOrigin_CUSTOM_CA,
					CaCertificatesPem: []string{caPEM},
				}}}
			}
			ctx := userCtx(testOwnerA, "3", "s1")
			op, err := h.Create(ctx, req)
			require.NoError(t, err)
			var provider iamv1.IdentityProvider
			require.NoError(t, op.GetResponse().UnmarshalTo(&provider))
			res, err := h.Test(ctx, &iamv1.TestIdentityProviderRequest{ProviderId: provider.GetId()})
			require.NoError(t, err)
			require.False(t, res.GetPassed())
			require.Equal(t, tc.tls, res.GetTlsCheck().GetStatus())
			require.Equal(t, tc.metadata, res.GetMetadataCheck().GetStatus())
			require.Equal(t, tc.keys, res.GetKeysCheck().GetStatus())
			require.Equal(t, "NOT_RUN", res.GetEndToEndCheck().GetStatus())

			fresh, err := h.Get(ctx, &iamv1.GetIdentityProviderRequest{ProviderId: provider.GetId()})
			require.NoError(t, err)
			require.Equal(t, tc.metadata, fresh.GetLastTest().GetMetadataCheck().GetStatus())
			require.Equal(t, tc.keys, fresh.GetLastTest().GetKeysCheck().GetStatus())
		})
	}
}

func TestSAMLMetadataMatchesEntity(t *testing.T) {
	const entity = `<EntityDescriptor entityID="urn:example:idp"/>`
	const group = `<EntitiesDescriptor xmlns="` + samlMetadataNamespace + `">`
	for _, tc := range []struct {
		name, metadata string
		matches        bool
	}{
		{"nested group", group + `<EntitiesDescriptor>` + entity + `</EntitiesDescriptor></EntitiesDescriptor>`, true},
		{"duplicate descriptor", group + entity + entity + `</EntitiesDescriptor>`, false},
		{"wrong namespace", `<EntitiesDescriptor xmlns="urn:not-saml">` + entity + `</EntitiesDescriptor>`, false},
		{"trailing invalid content", group + entity + `</EntitiesDescriptor><broken>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.matches, samlMetadataMatchesEntity([]byte(tc.metadata), "urn:example:idp"))
		})
	}
}

type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{conns: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

func (l *chanListener) dialContext(_ context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}
