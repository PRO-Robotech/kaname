// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package identity_provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	cursorPrefix = "idp1."
	maxCursorLen = 1024
)

var idempotencyKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Config holds dependencies for IdentityProviderService Handler.
type Config struct {
	Store                    Store
	Accounts                 AccountReader
	OpsRepo                  operations.Repo
	Relations                authzguard.RelationChecker
	Freshness                Freshness
	FreshnessWindow          time.Duration
	WebAuthn                 WebAuthnChecker
	PublicBaseURL            string
	HumanLoginRuntimeEnabled bool
	ProbeDialContext         func(ctx context.Context, network, addr string) (net.Conn, error)
	Now                      func() time.Time
}

// Handler implements iamv1.IdentityProviderServiceServer.
type Handler struct {
	iamv1.UnimplementedIdentityProviderServiceServer
	store                    Store
	accounts                 AccountReader
	opsRepo                  operations.Repo
	relations                authzguard.RelationChecker
	freshness                Freshness
	freshnessWindow          time.Duration
	webAuthn                 WebAuthnChecker
	publicBaseURL            string
	humanLoginRuntimeEnabled bool
	probeDialContext         func(ctx context.Context, network, addr string) (net.Conn, error)
	now                      func() time.Time
}

// NewHandler constructs IdentityProviderServiceServer.
func NewHandler(cfg Config) *Handler {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	fw := cfg.FreshnessWindow
	if fw <= 0 {
		fw = 15 * time.Minute
	}
	return &Handler{
		store:                    cfg.Store,
		accounts:                 cfg.Accounts,
		opsRepo:                  cfg.OpsRepo,
		relations:                cfg.Relations,
		freshness:                cfg.Freshness,
		freshnessWindow:          fw,
		webAuthn:                 cfg.WebAuthn,
		publicBaseURL:            cfg.PublicBaseURL,
		humanLoginRuntimeEnabled: cfg.HumanLoginRuntimeEnabled,
		probeDialContext:         cfg.ProbeDialContext,
		now:                      nowFn,
	}
}

func sessionNotFreshError() error {
	st := status.New(codes.PermissionDenied, "re-authentication required: present a credential again")
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason: "SESSION_NOT_FRESH",
		Domain: refusaldomain.For(refusaldomain.ServiceIAM),
	})
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

func (h *Handler) requireAccountGetAuthority(ctx context.Context, accountID string) error {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return err
	}
	if err := shared.ValidateAccountID(accountID); err != nil {
		return err
	}
	if h.relations == nil {
		return authzguard.AuthzBackendUnavailable()
	}
	allowed, err := authzguard.AllowsVerb(ctx, h.relations, "v_get", "account", accountID)
	if err != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	if !allowed {
		return authzguard.PermissionDenied()
	}
	return nil
}

func (h *Handler) checkFreshness(ctx context.Context, userID string) error {
	if h.freshness == nil {
		return nil
	}
	at, found, err := h.freshness.LastPresentedAt(ctx, domain.UserID(userID))
	if err != nil {
		return status.Error(codes.Unavailable, "freshness check unavailable")
	}
	if !found || h.now().UTC().Sub(at) > h.freshnessWindow {
		return workloadfed.ErrSessionNotFresh
	}
	return nil
}

// authorizeWorkloadWrite enforces kaname#1185 §1:
// human principal + fresh ACR2 + Account.Update (`account#v_update`) + owner or super_admin.
func (h *Handler) authorizeWorkloadWrite(ctx context.Context, accountID string) (actorUserID string, txAuthFn func(context.Context, bool) error, txFreshFn func(context.Context) error, err error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return "", nil, nil, err
	}
	if err := shared.ValidateAccountID(accountID); err != nil {
		return "", nil, nil, err
	}
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return "", nil, nil, err
	}
	if principal.Type != "user" {
		return "", nil, nil, authzguard.PermissionDenied()
	}
	if err := h.checkFreshness(ctx, principal.ID); err != nil {
		return "", nil, nil, mapErr(err)
	}
	if h.accounts == nil || h.relations == nil {
		return "", nil, nil, authzguard.AuthzBackendUnavailable()
	}
	subject := "user:" + principal.ID
	ownerID, err := h.accounts.GetAccountOwner(ctx, domain.AccountID(accountID))
	if err != nil {
		return "", nil, nil, authzguard.PermissionDenied()
	}
	isOwner := string(ownerID) == principal.ID
	if !isOwner {
		admin, azErr := authzguard.SubjectIsClusterAdminPlainE(ctx, h.relations, subject)
		if azErr != nil {
			return "", nil, nil, authzguard.AuthzBackendUnavailable()
		}
		if !admin {
			return "", nil, nil, authzguard.PermissionDenied()
		}
	}
	// Also enforce active Account.Update (`account#v_update`) unless cluster super_admin.
	if isOwner {
		canUpdate, azErr := authzguard.AllowsVerb(ctx, h.relations, "v_update", "account", accountID)
		if azErr != nil {
			return "", nil, nil, authzguard.AuthzBackendUnavailable()
		}
		if !canUpdate {
			return "", nil, nil, authzguard.PermissionDenied()
		}
	}

	txAuthFn = func(txCtx context.Context, isAccountOwner bool) error {
		if isAccountOwner {
			canUpdate, azErr := authzguard.AllowsVerb(txCtx, h.relations, "v_update", "account", accountID)
			if azErr == nil && canUpdate {
				return nil
			}
			return workloadfed.ErrAuthorityLost
		}
		admin, azErr := authzguard.SubjectIsClusterAdminPlainE(txCtx, h.relations, subject)
		if azErr != nil || !admin {
			return workloadfed.ErrAuthorityLost
		}
		return nil
	}
	txFreshFn = func(txCtx context.Context) error {
		return h.checkFreshness(txCtx, principal.ID)
	}
	return principal.ID, txAuthFn, txFreshFn, nil
}

// authorizeHumanLoginWrite enforces kaname#1194:
// account owner ONLY + fresh registered WebAuthn confirmation (ACR >= 3 + enrolled access key + fresh session).
func (h *Handler) authorizeHumanLoginWrite(ctx context.Context, accountID string) (actorUserID string, txFreshFn func(context.Context) error, err error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return "", nil, err
	}
	if err := shared.ValidateAccountID(accountID); err != nil {
		return "", nil, err
	}
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "3")
	if err != nil {
		return "", nil, err
	}
	if principal.Type != "user" {
		return "", nil, authzguard.PermissionDenied()
	}
	if err := h.checkFreshness(ctx, principal.ID); err != nil {
		return "", nil, mapErr(err)
	}
	if h.webAuthn != nil {
		enrolled, werr := h.webAuthn.AccessKeyEnrolled(ctx, domain.UserID(principal.ID))
		if werr != nil {
			return "", nil, status.Error(codes.Unavailable, "webauthn enrollment check unavailable")
		}
		if !enrolled {
			return "", nil, authzguard.PermissionDenied()
		}
	}
	if h.accounts == nil {
		return "", nil, authzguard.AuthzBackendUnavailable()
	}
	ownerID, err := h.accounts.GetAccountOwner(ctx, domain.AccountID(accountID))
	if err != nil {
		return "", nil, authzguard.PermissionDenied()
	}
	if string(ownerID) != principal.ID {
		return "", nil, authzguard.PermissionDenied()
	}
	txFreshFn = func(txCtx context.Context) error {
		if h.webAuthn != nil {
			enrolled, werr := h.webAuthn.AccessKeyEnrolled(txCtx, domain.UserID(principal.ID))
			if werr != nil || !enrolled {
				return workloadfed.ErrAuthorityLost
			}
		}
		return h.checkFreshness(txCtx, principal.ID)
	}
	return principal.ID, txFreshFn, nil
}

func resolveIdempotencyKey(ctx context.Context, bodyKey string) (string, error) {
	bodyKey = strings.TrimSpace(bodyKey)
	var hdrKey string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		vals := md.Get("idempotency-key")
		if len(vals) > 1 {
			return "", shared.InvalidArg("idempotency_key", "duplicate idempotency-key metadata")
		}
		if len(vals) == 1 {
			hdrKey = strings.TrimSpace(vals[0])
		}
	}
	if bodyKey != "" && hdrKey != "" && bodyKey != hdrKey {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key in request body and metadata differ")
	}
	key := bodyKey
	if key == "" {
		key = hdrKey
	}
	if key == "" {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key is required")
	}
	if !idempotencyKeyRE.MatchString(key) {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key must match ^[A-Za-z0-9_-]{1,128}$")
	}
	return key, nil
}

type cursorScope struct {
	accountID     string
	principalType string
	principalID   string
	sessionID     string
	credentialID  string
	purpose       string
	pageSize      int
}

func cursorScopeFromContext(ctx context.Context, accountID string, purpose workloadfed.Purpose, pageSize int) cursorScope {
	p := operations.PrincipalFromContext(ctx)
	sid, _ := callerorigin.SessionIDFrom(ctx)
	cid, _ := callerorigin.CredentialIDFrom(ctx)
	return cursorScope{
		accountID:     accountID,
		principalType: p.Type,
		principalID:   p.ID,
		sessionID:     sid,
		credentialID:  cid,
		purpose:       string(purpose),
		pageSize:      pageSize,
	}
}

func (s cursorScope) encode(lastID string) string {
	if lastID == "" {
		return ""
	}
	body := base64.RawURLEncoding.EncodeToString([]byte(lastID))
	view, _ := json.Marshal([]string{
		s.accountID,
		s.principalType,
		s.principalID,
		s.sessionID,
		s.credentialID,
		s.purpose,
		strconv.Itoa(s.pageSize),
		body,
	})
	digest := sha256.Sum256(view)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(digest[:]) + "." + body
}

func (s cursorScope) decode(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	invalid := shared.InvalidArg("page_token", "page_token is invalid or does not match caller and query")
	if len(raw) > maxCursorLen {
		return "", invalid
	}
	rest, ok := strings.CutPrefix(raw, cursorPrefix)
	if !ok {
		return "", invalid
	}
	_, body, ok := strings.Cut(rest, ".")
	if !ok || body == "" {
		return "", invalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(decoded) == 0 {
		return "", invalid
	}
	lastID := string(decoded)
	if s.encode(lastID) != raw {
		return "", invalid
	}
	return lastID, nil
}

func (h *Handler) filterBindingsBySAKeyListVisibility(ctx context.Context, items []workloadfed.ExternalIssuerDetails) error {
	if len(items) == 0 {
		return nil
	}
	uniqueSA := make(map[string]struct{})
	for i := range items {
		for svaID := range items[i].ActiveBindingsBySA {
			if svaID != "" {
				uniqueSA[svaID] = struct{}{}
			}
		}
	}
	if len(uniqueSA) == 0 {
		for i := range items {
			items[i].ActiveBindings = 0
		}
		return nil
	}
	if h.relations == nil {
		return authzguard.AuthzBackendUnavailable()
	}
	subject, ok := authzguard.PrincipalSubject(ctx)
	if !ok {
		for i := range items {
			items[i].ActiveBindings = 0
		}
		return nil
	}
	admin, adminErr := authzguard.SubjectIsClusterAdminPlainE(ctx, h.relations, subject)
	if admin {
		for i := range items {
			item := &items[i]
			var total int64
			for _, cnt := range item.ActiveBindingsBySA {
				total += cnt
			}
			item.ActiveBindings = total
		}
		return nil
	}
	batchChecker, ok := h.relations.(authzfilter.BatchObjectChecker)
	if !ok {
		return authzguard.AuthzBackendUnavailable()
	}
	objects := make([]string, 0, len(uniqueSA))
	for svaID := range uniqueSA {
		objects = append(objects, "iam_service_account:"+svaID)
	}
	sort.Strings(objects)
	held, err := authzfilter.HeldOn(ctx, batchChecker, subject, "v_list", objects)
	if err != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	if adminErr != nil {
		for _, obj := range objects {
			if !held[obj] {
				return authzguard.AuthzBackendUnavailable()
			}
		}
	}
	for i := range items {
		item := &items[i]
		var visibleCount int64
		for svaID, cnt := range item.ActiveBindingsBySA {
			if held["iam_service_account:"+svaID] {
				visibleCount += cnt
			}
		}
		item.ActiveBindings = visibleCount
	}
	return nil
}

func (h *Handler) executeCommand(
	ctx context.Context,
	cmdReq workloadfed.ExternalIssuerCommandRequest,
	idempotencyKey string,
	request proto.Message,
	opDesc string,
	purpose workloadfed.Purpose,
) (*operations.Operation, error) {
	if h.store == nil || h.opsRepo == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, shared.InvalidArg("idempotency_key", "idempotency_key is required")
	}
	legacyDigest, derr := shared.PreviousFederationRequestDigest(request, cmdReq.Kind, cmdReq.AccountID, false)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	cmdReq.LegacyRequestDigest = legacyDigest
	digest, derr := workloadfed.ComputeCommandDigest(cmdReq)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	cmdReq.HasIdempotencyKey = true
	cmdReq.RequestKey = sha256.Sum256([]byte(idempotencyKey))
	cmdReq.RequestDigest = digest
	existingOpID, savedDigest, found, lerr := h.store.LookupExternalIssuerCommandIdempotency(
		ctx, cmdReq.AccountID, cmdReq.ActorUserID, cmdReq.RequestKey,
	)
	if lerr != nil {
		return nil, mapErr(lerr)
	}
	if found {
		existingOp, gerr := h.opsRepo.Get(ctx, existingOpID)
		if gerr != nil || existingOp == nil {
			return nil, status.Error(codes.Unavailable, "failed to load idempotent operation")
		}
		if !cmdReq.MatchesRequestDigest(savedDigest, !existingOp.Metadata.MessageIs(&iamv1.UpdateAccountMetadata{})) {
			return nil, status.Error(codes.AlreadyExists, workloadfed.ErrIdempotencyConflict.Error())
		}
		return existingOp, nil
	}

	opMeta := shared.IdentityProviderOperationMetadata(cmdReq.Kind, cmdReq.AccountID, cmdReq.ProviderID, domainPurposeToProto(purpose))
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		opDesc,
		opMeta,
	)
	if err != nil {
		return nil, err
	}
	if err := shared.PrepareFederationOperation(ctx, h.opsRepo, h.store, &cmdReq, op); err != nil {
		return nil, err
	}
	cmdReq.OperationID = op.ID

	var builtResp *anypb.Any
	outcome, existingOpID, aerr := h.store.ExecuteExternalIssuerCommandAtomic(
		ctx,
		cmdReq,
		func(o workloadfed.ExternalIssuerCommandOutcome) (string, []byte, error) {
			pb := &iamv1.IdentityProvider{
				Id:             o.ProviderID,
				AccountId:      o.AccountID,
				Purpose:        domainPurposeToProto(o.Purpose),
				State:          domainStateToProto(o.State),
				Etag:           o.ETag,
				ObjectRevision: o.ObjectRevision,
				ConfigRevision: o.ConfigRevision,
				TrustEpoch:     o.TrustEpoch,
			}
			if o.Purpose == workloadfed.PurposeWorkload && (o.AssertionAudience != "" || o.PolicyVersion > 0) {
				wv := &iamv1.WorkloadIdentityProviderView{
					AssertionAudience: o.AssertionAudience,
				}
				if o.PolicyVersion > 0 {
					wv.Policies = []*iamv1.WorkloadIdentityProviderPolicy{
						{
							Version: o.PolicyVersion,
							Digest:  o.PolicyDigest,
						},
					}
				}
				pb.Config = &iamv1.IdentityProvider_Workload{Workload: wv}
			}
			respAny, anerr := anypb.New(pb)
			if anerr != nil {
				return "", nil, anerr
			}
			builtResp = respAny
			return respAny.GetTypeUrl(), respAny.GetValue(), nil
		},
	)
	if aerr != nil {
		mapped := mapErr(aerr)
		_ = h.opsRepo.MarkError(ctx, op.ID, status.Convert(mapped).Proto())
		return nil, mapped
	}
	if existingOpID != "" {
		if cmdReq.AdmitOperation == nil {
			_ = h.opsRepo.MarkError(ctx, op.ID, status.New(codes.Aborted, "superseded by concurrent idempotent operation").Proto())
		}
		existingOp, gerr := h.opsRepo.Get(ctx, existingOpID)
		if gerr != nil {
			return nil, status.Error(codes.Unavailable, "failed to load idempotent operation")
		}
		return existingOp, nil
	}

	// Best-effort refresh of full projection for immediate caller ergonomics;
	// Operation is already durably committed in PostgreSQL.
	if det, gerr := h.store.GetIdentityProviderByID(ctx, outcome.ProviderID); gerr == nil {
		items := []workloadfed.ExternalIssuerDetails{det}
		if ferr := h.filterBindingsBySAKeyListVisibility(ctx, items); ferr == nil {
			if fullAny, anerr := anypb.New(detailsToProto(items[0], h.now().UTC(), h.publicBaseURL)); anerr == nil {
				builtResp = fullAny
			}
		}
	}
	op.Done = true
	op.Response = builtResp
	return &op, nil
}

func (h *Handler) runProviderTest(ctx context.Context, det workloadfed.ExternalIssuerDetails, policyVersion int64) workloadfed.TestSummary {
	now := h.now().UTC()
	iss := det.Issuer
	summary := workloadfed.TestSummary{
		Kind:     string(iss.Purpose),
		TestedAt: now,
	}

	switch iss.Purpose {
	case workloadfed.PurposeWorkload:
		if len(det.Policies) == 0 {
			summary.TestedRevision = iss.ObjectRevision
			summary.TLSCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "NO_POLICY"}
			summary.MetadataCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "NO_POLICY", Message: "no policy versions registered"}
			summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "NO_POLICY"}
			summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "NO_POLICY"}
			return summary
		}
		var targetPol *workloadfed.IssuerPolicy
		if policyVersion > 0 {
			for i := range det.Policies {
				if det.Policies[i].Version == policyVersion {
					targetPol = &det.Policies[i]
					break
				}
			}
		} else {
			targetPol = &det.Policies[len(det.Policies)-1]
		}
		if targetPol == nil {
			summary.TestedRevision = policyVersion
			summary.TLSCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "POLICY_NOT_FOUND"}
			summary.MetadataCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "POLICY_NOT_FOUND", Message: "requested policy_version not found"}
			summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "POLICY_NOT_FOUND"}
			summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "POLICY_NOT_FOUND"}
			return summary
		}
		summary.TestedRevision = targetPol.Version
		snap := det.SnapshotsByVersion[targetPol.Version]
		switch targetPol.TrustMode {
		case workloadfed.TrustModeOIDCJWKS:
			tlsOut, metaOut, keysOut := workloadfed.ProbeWorkloadOIDCEndpoint(
				ctx, iss.Issuer, targetPol.SourceConfig, targetPol.AllowedAlgorithms, targetPol.TransportTrust, h.probeDialContext,
			)
			summary.TLSCheck = tlsOut
			summary.MetadataCheck = metaOut
			summary.KeysCheck = keysOut
			if tlsOut.Status == "PASSED" && metaOut.Status == "PASSED" && keysOut.Status == "PASSED" {
				if policyReadiness(iss, *targetPol, snap, now) == workloadfed.ReadinessReady {
					summary.KeysCheck = workloadfed.CheckOutcome{
						Status:                      "PASSED",
						Code:                        "JWKS_AND_SNAPSHOT_READY",
						Message:                     "remote JWKS verified and local keyset snapshot confirmed",
						Origin:                      keysOut.Origin,
						VerifiedCAThumbprintsSHA256: keysOut.VerifiedCAThumbprintsSHA256,
						KeyCount:                    snap.KeyCount,
					}
					summary.EndToEndCheck = workloadfed.CheckOutcome{
						Status:  "NOT_RUN",
						Code:    "REQUIRES_LIVE_WORKLOAD_EXCHANGE",
						Message: "discovery, JWKS, and local snapshot ready; verify end-to-end exchange from the workload",
					}
					summary.Passed = true
				} else {
					summary.EndToEndCheck = workloadfed.CheckOutcome{
						Status:  "NOT_RUN",
						Code:    "AWAITING_SNAPSHOT_AND_LIVE_EXCHANGE",
						Message: "remote discovery/JWKS verified; awaiting confirmed local snapshot and live workload exchange",
					}
					summary.Passed = true
				}
			} else {
				summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "PREREQUISITE_FAILED"}
			}
		default: // MANAGED_PUSH or PINNED
			summary.TLSCheck = workloadfed.CheckOutcome{Status: "NOT_APPLICABLE", Code: "NO_OUTBOUND_HTTPS_KEY_FETCH"}
			summary.MetadataCheck = workloadfed.CheckOutcome{Status: "PASSED", Code: "POLICY_VALIDATED"}
			if policyReadiness(iss, *targetPol, snap, now) == workloadfed.ReadinessReady {
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "PASSED", Code: "SNAPSHOT_CONFIRMED", KeyCount: snap.KeyCount}
				summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "REQUIRES_LIVE_WORKLOAD_EXCHANGE", Message: "keys ready; verify live exchange from the workload"}
				summary.Passed = true
			} else {
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "KEYS_NOT_READY", Message: "policy has no confirmed non-stale keyset snapshot"}
				summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "KEYS_NOT_READY"}
			}
		}

	case workloadfed.PurposeHumanLogin:
		summary.TestedRevision = iss.ConfigRevision
		switch iss.HumanProtocol {
		case workloadfed.HumanProtocolOIDC:
			if iss.OIDCConfig == nil {
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "OIDC_CONFIG_MISSING"}
				return summary
			}
			tlsOut, metaOut, keysOut := workloadfed.ProbeOIDCEndpoint(
				ctx, iss.OIDCConfig.Issuer, iss.OIDCConfig.DiscoveryURL, nil, iss.TransportTrust, h.probeDialContext,
			)
			summary.TLSCheck = tlsOut
			summary.MetadataCheck = metaOut
			summary.KeysCheck = keysOut
			if tlsOut.Status == "PASSED" && metaOut.Status == "PASSED" && keysOut.Status == "PASSED" {
				summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "ISOLATED_TEST_NO_SESSION", Message: "TLS, metadata, and JWKS verified without creating a session"}
				summary.Passed = true
			} else {
				summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "PREREQUISITE_FAILED"}
			}
		case workloadfed.HumanProtocolSAML:
			summary.EndToEndCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "ISOLATED_TEST_NO_SESSION"}
			if iss.SAMLConfig == nil {
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "SAML_CONFIG_MISSING"}
				return summary
			}
			if iss.SAMLConfig.MetadataURL == "" {
				summary.TLSCheck = workloadfed.CheckOutcome{Status: "NOT_APPLICABLE", Code: "LOCAL_METADATA_REF"}
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "SAML_METADATA_REF_NOT_RESOLVED"}
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "SAML_METADATA_REF_NOT_RESOLVED"}
				return summary
			}
			originPolicy, err := iss.TransportTrust.OriginPolicy(iss.SAMLConfig.MetadataURL)
			if err != nil {
				summary.TLSCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "ORIGIN_NOT_APPROVED", Message: err.Error()}
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				return summary
			}
			client, err := workloadfed.BuildOriginHTTPClient(originPolicy, 10*time.Second, h.probeDialContext)
			if err != nil {
				summary.TLSCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "TLS_CONFIG_ERROR", Message: err.Error(), Origin: originPolicy.Origin}
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				return summary
			}
			if tr, ok := client.Transport.(*http.Transport); ok {
				defer tr.CloseIdleConnections()
			}
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, iss.SAMLConfig.MetadataURL, nil)
			if rerr != nil {
				summary.TLSCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "INVALID_METADATA_URL", Message: rerr.Error()}
				return summary
			}
			resp, derr := client.Do(req) // #nosec G704 -- URL проверен transportTrust.OriginPolicy, транспорт с проверкой SafeIPAllowed и без редиректов
			if derr != nil {
				summary.TLSCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "TLS_OR_NETWORK_ERROR", Message: derr.Error(), Origin: originPolicy.Origin, VerifiedCAThumbprintsSHA256: originPolicy.CACertificateThumbprintsSHA256}
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
				return summary
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, workloadfed.MaxKeysetPayloadBytes+1))
			_ = resp.Body.Close()
			summary.TLSCheck = workloadfed.CheckOutcome{Status: "PASSED", Code: "TLS_VERIFIED", Origin: originPolicy.Origin, VerifiedCAThumbprintsSHA256: originPolicy.CACertificateThumbprintsSHA256}
			if resp.StatusCode != http.StatusOK || readErr != nil || len(body) > workloadfed.MaxKeysetPayloadBytes || !samlMetadataMatchesEntity(body, iss.SAMLConfig.EntityID) {
				summary.MetadataCheck = workloadfed.CheckOutcome{Status: "FAILED", Code: "SAML_METADATA_INVALID", Message: fmt.Sprintf("HTTP %d or missing unique descriptor for configured entity ID", resp.StatusCode), Origin: originPolicy.Origin}
				summary.KeysCheck = workloadfed.CheckOutcome{Status: "SKIPPED", Code: "METADATA_FAILED"}
				return summary
			}
			summary.MetadataCheck = workloadfed.CheckOutcome{Status: "PASSED", Code: "SAML_ENTITY_MATCHED", Origin: originPolicy.Origin}
			summary.KeysCheck = workloadfed.CheckOutcome{Status: "NOT_RUN", Code: "SAML_SIGNING_KEYS_NOT_VERIFIED", Origin: originPolicy.Origin}
		}
	}
	return summary
}

const samlMetadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata"

type samlMetadataDescriptor struct {
	XMLName    xml.Name
	Attributes []xml.Attr               `xml:",any,attr"`
	Entities   []samlMetadataDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	Groups     []samlMetadataDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
}

func (d samlMetadataDescriptor) countEntityMatches(entityID string) int {
	if d.XMLName.Space != samlMetadataNamespace {
		return 0
	}
	switch d.XMLName.Local {
	case "EntityDescriptor":
		var identifier string
		var seenID bool
		for _, attr := range d.Attributes {
			if attr.Name != (xml.Name{Local: "entityID"}) {
				continue
			}
			if seenID {
				return 0
			}
			seenID, identifier = true, attr.Value
		}
		if identifier != "" && identifier == entityID {
			return 1
		}
		return 0
	case "EntitiesDescriptor":
		matches := 0
		for _, entity := range d.Entities {
			matches += entity.countEntityMatches(entityID)
		}
		for _, group := range d.Groups {
			matches += group.countEntityMatches(entityID)
		}
		return matches
	default:
		return 0
	}
}

func samlMetadataMatchesEntity(body []byte, entityID string) bool {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	var descriptor samlMetadataDescriptor
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return descriptor.countEntityMatches(entityID) == 1
		}
		if err != nil {
			return false
		}
		switch token := token.(type) {
		case xml.StartElement:
			if descriptor.XMLName.Local != "" || decoder.DecodeElement(&descriptor, &token) != nil {
				return false
			}
		case xml.CharData:
			if len(bytes.TrimSpace(token)) != 0 {
				return false
			}
		}
	}
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, workloadfed.ErrSessionNotFresh):
		return sessionNotFreshError()
	case errors.Is(err, workloadfed.ErrAuthorityLost):
		return authzguard.PermissionDenied()
	case errors.Is(err, workloadfed.ErrIdempotencyConflict):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, workloadfed.ErrETagMismatch), errors.Is(err, workloadfed.ErrGenerationConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, workloadfed.ErrPurposeMismatch),
		errors.Is(err, workloadfed.ErrHumanLoginDisabled),
		errors.Is(err, workloadfed.ErrLegacyFieldLoss),
		errors.Is(err, workloadfed.ErrRetirePrecondition),
		errors.Is(err, workloadfed.ErrChainInactive),
		errors.Is(err, workloadfed.ErrKeyMaterialRevoked),
		errors.Is(err, workloadfed.ErrKeyMaterialConflict):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, workloadfed.ErrUnknownProvider), errors.Is(err, workloadfed.ErrUnknownKey):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, workloadfed.ErrInvalidArgument),
		errors.Is(err, workloadfed.ErrAccountMismatch),
		errors.Is(err, workloadfed.ErrTransportTrustInvalid),
		errors.Is(err, workloadfed.ErrTransportTrustOriginDenied):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return shared.MapRepoErr(err)
	}
}
