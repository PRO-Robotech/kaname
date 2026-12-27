// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type probeRFC8693ContractResp struct {
	Passed                   bool   `json:"passed"`
	PositiveHTTPStatus       int    `json:"positive_http_status"`
	CacheControl             string `json:"cache_control"`
	Pragma                   string `json:"pragma"`
	TokenType                string `json:"token_type"`
	IssuedTokenType          string `json:"issued_token_type"`
	ExpiresIn                int    `json:"expires_in"`
	UnsupportedGrantStatus   int    `json:"unsupported_grant_status"`
	UnsupportedGrantError    string `json:"unsupported_grant_error"`
	AssertionSmuggleStatus   int    `json:"assertion_smuggle_status"`
	AssertionSmuggleError    string `json:"assertion_smuggle_error"`
	ForbiddenParamStatus     int    `json:"forbidden_param_status"`
	ForbiddenParamError      string `json:"forbidden_param_error"`
	InvalidTargetStatus      int    `json:"invalid_target_status"`
	InvalidTargetError       string `json:"invalid_target_error"`
	QueryParamSmuggleStatus  int    `json:"query_param_smuggle_status"`
	QueryParamSmuggleError   string `json:"query_param_smuggle_error"`
	DiscoveryAdvertisesGrant bool   `json:"discovery_advertises_grant"`
	FailureDetail            string `json:"failure_detail,omitempty"`
}

type sharedSAConfigReport struct {
	ProjectID                         string `json:"project_id"`
	SharedSAID                        string `json:"shared_sa_id"`
	ProviderAID                       string `json:"provider_a_id"`
	ProviderBID                       string `json:"provider_b_id"`
	DistinctAudiences                 bool   `json:"distinct_audiences"`
	InitialReadBothOK                 bool   `json:"initial_read_both_ok"`
	InitialWriteBothDenied            bool   `json:"initial_write_both_denied"`
	OwnerControlReadUnchanged         bool   `json:"owner_control_read_unchanged"`
	GrantRolePropagatedBoth           bool   `json:"grant_role_propagated_both"`
	RevokeRolePropagatedBoth          bool   `json:"revoke_role_propagated_both"`
	RevokeLinkADeniedA                bool   `json:"revoke_link_a_denied_a"`
	RevokeLinkAPreservedB             bool   `json:"revoke_link_a_preserved_b"`
	RebindLinkASucceededBeforeDisable bool   `json:"rebind_link_a_succeeded_before_disable"`
	DisableProviderADeniedActiveA     bool   `json:"disable_provider_a_denied_active_a"`
	DisableProviderADeniedFreshA      bool   `json:"disable_provider_a_denied_fresh_a"`
	DisableProviderAPreservedB        bool   `json:"disable_provider_a_preserved_b"`
	Passed                            bool   `json:"passed"`
}

type twoSASameAccountReport struct {
	ProjectID               string `json:"project_id"`
	SAReadOnlyID            string `json:"sa_ro_id"`
	SAReadWriteID           string `json:"sa_rw_id"`
	ProviderROID            string `json:"provider_ro_id"`
	ProviderRWID            string `json:"provider_rw_id"`
	ROGetStatus             int    `json:"ro_get_status"`
	ROUpdateStatus          int    `json:"ro_update_status"`
	ROCheckVGet             bool   `json:"ro_check_v_get"`
	ROCheckVUpdate          bool   `json:"ro_check_v_update"`
	OwnerControlUnchangedRO bool   `json:"owner_control_unchanged_after_ro_refusal"`
	RWGetStatus             int    `json:"rw_get_status"`
	RWUpdateStatus          int    `json:"rw_update_status"`
	RWCheckVGet             bool   `json:"rw_check_v_get"`
	RWCheckVUpdate          bool   `json:"rw_check_v_update"`
	RWMutationReadbackOK    bool   `json:"rw_mutation_readback_ok"`
	Passed                  bool   `json:"passed"`
}

type identityProviderContractReport struct {
	RegisteredViaNewAPI          bool                     `json:"registered_via_new_api"`
	PurposeWorkloadVerified      bool                     `json:"purpose_workload_verified"`
	ListFilterVerified           bool                     `json:"list_filter_verified"`
	TestEndpointVerified         bool                     `json:"test_endpoint_verified"`
	CreateResultAndReplayMatched bool                     `json:"create_result_and_replay_matched"`
	PublishedPoliciesMatched     bool                     `json:"published_policies_matched"`
	AccountCompatGetMatched      bool                     `json:"account_compat_get_matched"`
	AccountCompatUpdateUnified   bool                     `json:"account_compat_update_unified"`
	HumanLoginStepUpRefused      bool                     `json:"human_login_step_up_refused"`
	CrossTenantIDPGetDenied      bool                     `json:"cross_tenant_idp_get_denied"`
	NameOnlyKSARecreateAllowed   bool                     `json:"name_only_ksa_recreate_allowed"`
	NameOnlyOldUID               string                   `json:"name_only_old_uid"`
	NameOnlyNewUID               string                   `json:"name_only_new_uid"`
	RevokedOldProjectedDenied    bool                     `json:"revoked_old_projected_jwt_denied"`
	RevokedFreshProjectedDenied  bool                     `json:"revoked_fresh_projected_jwt_denied"`
	RFC8693KindA                 probeRFC8693ContractResp `json:"rfc8693_kind_a"`
	RFC8693KindB                 probeRFC8693ContractResp `json:"rfc8693_kind_b"`
}

func buildCreateWorkloadIDPBody(accountID, name, issuer, sourceRef, idemKey string) map[string]any {
	return map[string]any{
		"accountId":      accountID,
		"name":           name,
		"purpose":        "WORKLOAD",
		"idempotencyKey": idemKey,
		"workload": map[string]any{
			"issuer":    issuer,
			"profile":   "KUBERNETES",
			"trustMode": "MANAGED_PUSH",
			"sourceConfig": map[string]string{
				"source_ref":    sourceRef,
				"publisher_san": publisherSPIFFE,
			},
			"allowedAlgorithms":        []string{"RS256", "ES256"},
			"maxJwtLifetimeSeconds":    3600,
			"maxAccessTokenTtlSeconds": 300,
		},
	}
}

type idpViewDoc struct {
	ID        string `json:"id"`
	AccountID string `json:"accountId"`
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	State     string `json:"state"`
	Readiness string `json:"readiness"`
	ETag      string `json:"etag"`
	Workload  *struct {
		Issuer              string      `json:"issuer"`
		Profile             string      `json:"profile"`
		TrustMode           string      `json:"trustMode"`
		AssertionAudience   string      `json:"assertionAudience"`
		ActiveBindingsCount json.Number `json:"activeBindingsCount"`
		Policies            []struct {
			Version          json.Number `json:"version"`
			Digest           string      `json:"digest"`
			KeysetGeneration json.Number `json:"keysetGeneration"`
			Readiness        string      `json:"readiness"`
		} `json:"policies"`
	} `json:"workload"`
}

func createWorkloadIdentityProvider(
	ctx context.Context,
	kc *kanameClients,
	bearer, accountID, name, issuer, sourceRef, idemKey string,
) (issuerCreatedInfo, string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost,
		kc.publicURL+"/iam/v1/identityProviders", bearer, nil,
		buildCreateWorkloadIDPBody(accountID, name, issuer, sourceRef, idemKey), &op)
	if err != nil {
		return issuerCreatedInfo{}, "", err
	}
	if code != http.StatusOK {
		return issuerCreatedInfo{}, "", fmt.Errorf("IdentityProvider.Create %q HTTP %d: %s", name, code, truncateMsg(raw))
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return issuerCreatedInfo{}, op.ID, err
	}
	got, err := getCreatedProvider(op.Response, accountID, name, issuer)
	if err != nil {
		return issuerCreatedInfo{}, op.ID, err
	}
	pv, _ := got.Workload.Policies[0].Version.Int64()
	info := issuerCreatedInfo{
		ProviderID:        got.ID,
		AssertionAudience: got.Workload.AssertionAudience,
		PolicyVersion:     pv,
		PolicyDigest:      got.Workload.Policies[0].Digest,
		ETag:              got.ETag,
	}
	current, err := getIdentityProviderView(ctx, kc, bearer, info.ProviderID)
	if err != nil {
		return info, op.ID, err
	}
	if !reflect.DeepEqual(got, current) {
		return info, op.ID, fmt.Errorf("IdentityProvider.Create %q differs from Get", name)
	}
	// A completed mutation must still expose its typed outcome when replayed
	// through either API and when subsequently read through Operation.Get.
	for _, req := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/iam/v1/identityProviders", buildCreateWorkloadIDPBody(accountID, name, issuer, sourceRef, idemKey)},
		{http.MethodPatch, "/iam/v1/accounts/" + url.PathEscape(accountID), buildCreateIssuerBody(name, issuer, sourceRef, idemKey)},
		{http.MethodGet, "/operations/" + url.PathEscape(op.ID), nil},
	} {
		var repeated apiOperation
		code, _, err := kc.doJSON(ctx, kc.publicHTTP, req.method, kc.publicURL+req.path, bearer, nil, req.body, &repeated)
		if err != nil || code != http.StatusOK || repeated.ID != op.ID || !repeated.Done || repeated.Error != nil {
			return info, op.ID, fmt.Errorf("%s %s: expected completed operation %s, got %s (HTTP %d, err=%v)", req.method, req.path, op.ID, repeated.ID, code, err)
		}
		if req.method == http.MethodPatch {
			if err := verifyAccountResult(repeated.Response, accountID, info); err != nil {
				return info, op.ID, err
			}
			continue
		}
		replay, err := getCreatedProvider(repeated.Response, accountID, name, issuer)
		if err != nil || !reflect.DeepEqual(got, replay) {
			return info, op.ID, fmt.Errorf("%s %s: operation result changed (err=%v)", req.method, req.path, err)
		}
	}
	return info, op.ID, nil
}

func getCreatedProvider(raw json.RawMessage, accountID, name, issuer string) (idpViewDoc, error) {
	var response struct {
		Type string `json:"@type"`
		idpViewDoc
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return idpViewDoc{}, fmt.Errorf("IdentityProvider.Create response: %w", err)
	}
	v := response.idpViewDoc
	if response.Type != "type.googleapis.com/kaname.cloud.iam.v1.IdentityProvider" || v.ID == "" || v.AccountID != accountID || v.Name != name || v.Purpose != "WORKLOAD" || v.ETag == "" ||
		v.Workload == nil || v.Workload.Issuer != issuer || v.Workload.AssertionAudience == "" || len(v.Workload.Policies) != 1 || v.Workload.Policies[0].Digest == "" || v.Workload.Policies[0].Version.String() != "1" {
		return v, fmt.Errorf("IdentityProvider.Create %q: invalid %q response or incomplete initial policy", name, response.Type)
	}
	return v, nil
}

func verifyAccountResult(raw json.RawMessage, accountID string, info issuerCreatedInfo) error {
	var response struct {
		Type   string `json:"@type"`
		ID     string `json:"id"`
		Change struct {
			ProviderID        string      `json:"providerId"`
			AssertionAudience string      `json:"assertionAudience"`
			PolicyVersion     json.Number `json:"policyVersion"`
			PolicyDigest      string      `json:"policyDigest"`
		} `json:"externalIssuerChangeResult"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return err
	}
	c := response.Change
	pv, _ := c.PolicyVersion.Int64()
	if response.Type != "type.googleapis.com/kaname.cloud.iam.v1.Account" || response.ID != accountID || c.ProviderID != info.ProviderID || c.AssertionAudience != info.AssertionAudience || pv != info.PolicyVersion || c.PolicyDigest != info.PolicyDigest {
		return fmt.Errorf("Account.Update: operation does not match provider %s (type %q)", info.ProviderID, response.Type)
	}
	return nil
}

func verifyProviderPolicy(ctx context.Context, kc *kanameClients, owner verifiedHumanOwner, info issuerCreatedInfo, generation int64) error {
	view, err := getIdentityProviderView(ctx, kc, owner.ACR2Token, info.ProviderID)
	if err != nil {
		return err
	}
	if view.ID != info.ProviderID || view.AccountID != owner.AccountID || view.Purpose != "WORKLOAD" || view.Workload == nil || len(view.Workload.Policies) != 1 || view.Workload.AssertionAudience != info.AssertionAudience {
		return fmt.Errorf("incomplete IdentityProvider.Get for %s", info.ProviderID)
	}
	p := view.Workload.Policies[0]
	v, _ := p.Version.Int64()
	g, _ := p.KeysetGeneration.Int64()
	if v != info.PolicyVersion || p.Digest != info.PolicyDigest || g != generation {
		return fmt.Errorf("IdentityProvider.Get policy or generation mismatch for %s", info.ProviderID)
	}
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet, kc.publicURL+"/iam/v1/accounts/"+url.PathEscape(owner.AccountID)+"?includeExternalIssuers=true&externalIssuerProviderId="+url.QueryEscape(info.ProviderID), owner.ACR2Token, nil, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("Account.Get provider %s HTTP %d (err=%v)", info.ProviderID, code, err)
	}
	var acct iamv1.Account
	if err := protojson.Unmarshal(raw, &acct); err != nil {
		return fmt.Errorf("Account.Get: %w", err)
	}
	items := acct.GetExternalIssuers().GetItems()
	if len(items) != 1 || items[0].GetId() != info.ProviderID || items[0].GetAccountId() != owner.AccountID || items[0].GetAssertionAudience() != info.AssertionAudience || len(items[0].GetPolicies()) != 1 {
		return fmt.Errorf("Account.Get issuer mismatch for %s", info.ProviderID)
	}
	policy := items[0].GetPolicies()[0]
	if policy.GetVersion() != v || policy.GetDigest() != p.Digest || policy.GetActiveGeneration() != generation {
		return fmt.Errorf("Account.Get policy or generation mismatch for %s", info.ProviderID)
	}
	return nil
}

func getIdentityProviderView(ctx context.Context, kc *kanameClients, bearer, providerID string) (idpViewDoc, error) {
	var got idpViewDoc
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/identityProviders/"+url.PathEscape(providerID), bearer, nil, nil, &got)
	if err != nil || code != http.StatusOK {
		return got, fmt.Errorf("IdentityProvider.Get %s HTTP %d: %s (err=%v)", providerID, code, truncateMsg(raw), err)
	}
	return got, nil
}

func testIdentityProviderEndpoint(ctx context.Context, kc *kanameClients, bearer, providerID string) error {
	var resp struct {
		ProviderID string `json:"providerId"`
		Purpose    string `json:"purpose"`
		State      string `json:"state"`
		Readiness  string `json:"readiness"`
		Passed     bool   `json:"passed"`
	}
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost,
		kc.publicURL+"/iam/v1/identityProviders/"+url.PathEscape(providerID)+":test", bearer, nil, map[string]any{}, &resp)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("IdentityProvider.Test %s HTTP %d: %s (err=%v)", providerID, code, truncateMsg(raw), err)
	}
	if resp.ProviderID != providerID || resp.Purpose != "WORKLOAD" || !resp.Passed || resp.Readiness != "READY" {
		return fmt.Errorf("IdentityProvider.Test %s unexpected verdict: %+v", providerID, resp)
	}
	return nil
}

func disableIdentityProvider(ctx context.Context, kc *kanameClients, bearer, providerID, expectedETag, idemKey string) error {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost,
		kc.publicURL+"/iam/v1/identityProviders/"+url.PathEscape(providerID)+":disable", bearer, nil, map[string]any{
			"expectedEtag":   expectedETag,
			"idempotencyKey": idemKey,
		}, &op)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("IdentityProvider.Disable %s HTTP %d: %s (err=%v)", providerID, code, truncateMsg(raw), err)
	}
	_, err = kc.awaitOp(ctx, bearer, op)
	return err
}

func getProjectDescriptionAsOwner(ctx context.Context, kc *kanameClients, ownerBearer, projectID string) (string, error) {
	var doc struct {
		ID          string `json:"id"`
		Description string `json:"description"`
	}
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/projects/"+url.PathEscape(projectID), ownerBearer, nil, nil, &doc)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("owner Project.Get %s HTTP %d: %s (err=%v)", projectID, code, truncateMsg(raw), err)
	}
	return doc.Description, nil
}

func verifyAccountCompatAndHumanStepUp(
	ctx context.Context,
	kc *kanameClients,
	ownerA, ownerB verifiedHumanOwner,
	issuerA issuerCreatedInfo,
	issA string,
	out *identityProviderContractReport,
) error {
	// 1. Verify GET /iam/v1/identityProviders?accountId=...&purpose=WORKLOAD lists providerA.
	var listDoc struct {
		IdentityProviders []idpViewDoc `json:"identityProviders"`
	}
	lCode, lRaw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/identityProviders?accountId="+url.QueryEscape(ownerA.AccountID)+"&purpose=WORKLOAD&pageSize=100",
		ownerA.ACR2Token, nil, nil, &listDoc)
	if err != nil || lCode != http.StatusOK {
		return fmt.Errorf("IdentityProvider.List HTTP %d: %s (err=%v)", lCode, truncateMsg(lRaw), err)
	}
	foundA := false
	for _, it := range listDoc.IdentityProviders {
		if it.ID == issuerA.ProviderID && it.Purpose == "WORKLOAD" {
			foundA = true
		}
	}
	if !foundA {
		return fmt.Errorf("provider %s not found in IdentityProvider.List(purpose=WORKLOAD)", issuerA.ProviderID)
	}
	out.ListFilterVerified = true

	// 2. Verify cross-tenant GET /iam/v1/identityProviders/{providerA} by owner B is denied.
	xCode, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/identityProviders/"+url.PathEscape(issuerA.ProviderID), ownerB.ACR2Token, nil, nil, nil)
	if err != nil {
		return err
	}
	out.CrossTenantIDPGetDenied = (xCode == http.StatusForbidden || xCode == http.StatusNotFound)
	if !out.CrossTenantIDPGetDenied {
		return fmt.Errorf("cross-tenant IdentityProvider.Get expected 403/404, got %d", xCode)
	}

	// 3. Verify HUMAN_LOGIN creation with ACR2 requires step-up (403 acr_values:3) and never mixes into WORKLOAD.
	type oidcProbeConfig struct {
		Issuer   string   `json:"issuer"`
		ClientID string   `json:"clientId"`
		VaultRef string   `json:"clientSecretRef"`
		Scopes   []string `json:"scopes"`
	}
	type humanLoginProbePayload struct {
		AccountID      string          `json:"accountId"`
		Name           string          `json:"name"`
		Purpose        string          `json:"purpose"`
		IdempotencyKey string          `json:"idempotencyKey"`
		OIDC           oidcProbeConfig `json:"oidc"`
	}
	hCode, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost,
		kc.publicURL+"/iam/v1/identityProviders", ownerA.ACR2Token, nil, humanLoginProbePayload{
			AccountID:      ownerA.AccountID,
			Name:           "human-stepup-probe",
			Purpose:        "HUMAN_LOGIN",
			IdempotencyKey: "e2e-human-stepup-probe",
			OIDC: oidcProbeConfig{
				Issuer:   issA,
				ClientID: "e2e-web",
				VaultRef: "vault://kv/e2e-oidc-v1",
				Scopes:   []string{"openid"},
			},
		}, nil)
	if err != nil {
		return err
	}
	out.HumanLoginStepUpRefused = (hCode == http.StatusForbidden)
	if !out.HumanLoginStepUpRefused {
		return fmt.Errorf("HUMAN_LOGIN create with ACR2 expected 403 step-up, got %d", hCode)
	}

	// 4. Verify Account.Get(includeExternalIssuers=true) matches the exact IdentityProvider created via new API.
	if err := verifyProviderPolicy(ctx, kc, ownerA, issuerA, 0); err != nil {
		return err
	}
	out.AccountCompatGetMatched = true

	// 5. Verify Account.Update(externalIssuerChange) creates and disables via the exact same unified store!
	compatInfo, _, err := createManagedPushIssuer(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "kind-a-compat-check", issA, "kind-a-compat-src", "e2e-compat-create-01")
	if err != nil {
		return fmt.Errorf("Account.Update compat create: %w", err)
	}
	gotCompat, err := getIdentityProviderView(ctx, kc, ownerA.ACR2Token, compatInfo.ProviderID)
	if err != nil || gotCompat.Purpose != "WORKLOAD" || gotCompat.ID != compatInfo.ProviderID {
		return fmt.Errorf("Account.Update compat create not visible in IdentityProvider.Get: %+v err=%v", gotCompat, err)
	}
	if err := disableIdentityProvider(ctx, kc, ownerA.ACR2Token, compatInfo.ProviderID, gotCompat.ETag, "e2e-compat-disable-01"); err != nil {
		return fmt.Errorf("IdentityProvider.Disable on Account.Update-created provider: %w", err)
	}
	gotDisabled, err := getIdentityProviderView(ctx, kc, ownerA.ACR2Token, compatInfo.ProviderID)
	if err != nil || gotDisabled.State != "DISABLED" {
		return fmt.Errorf("compat provider expected DISABLED, got %+v err=%v", gotDisabled, err)
	}
	out.AccountCompatUpdateUnified = true
	return nil
}

// runSharedSAConfig1 executes DoD Configuration 1 (kaname#1185 & kaname#1186):
// One Account (Account A) + ONE Shared SA + TWO providers (kind-a & kind-b) with
// IDENTICAL iss and IDENTICAL sub=system:serviceaccount:r4:probe.
func runSharedSAConfig1(
	ctx context.Context,
	kc *kanameClients,
	ownerA verifiedHumanOwner,
	kubeA, kubeB kubeCluster,
	issA, issB string,
	jwksA, jwksB []byte,
	roleReader, roleUpdater string,
	uidAProbe, uidBProbe string,
) (sharedSAConfigReport, error) {
	var rep sharedSAConfigReport
	prjID, err := createProject(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-c1-shared", "c1-initial")
	if err != nil {
		return rep, err
	}
	saID, err := createServiceAccount(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-c1-sa-shared")
	if err != nil {
		return rep, err
	}
	rep.ProjectID = prjID
	rep.SharedSAID = saID

	provA, _, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "c1-kind-a", issA, "c1-kind-a-src", "e2e-c1-prov-a")
	if err != nil {
		return rep, err
	}
	provB, _, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "c1-kind-b", issB, "c1-kind-b-src", "e2e-c1-prov-b")
	if err != nil {
		return rep, err
	}
	rep.ProviderAID = provA.ProviderID
	rep.ProviderBID = provB.ProviderID
	rep.DistinctAudiences = (provA.ProviderID != provB.ProviderID && provA.AssertionAudience != provB.AssertionAudience)
	if !rep.DistinctAudiences {
		return rep, errors.New("config 1: two providers in same account with identical iss did not receive distinct providerId/assertionAudience")
	}
	if _, err := publishManagedJWKS(ctx, kc, ownerA.AccountID, provA.ProviderID, provA.PolicyVersion, "c1-kind-a-src", 0, jwksA); err != nil {
		return rep, err
	}
	if _, err := publishManagedJWKS(ctx, kc, ownerA.AccountID, provB.ProviderID, provB.PolicyVersion, "c1-kind-b-src", 0, jwksB); err != nil {
		return rep, err
	}

	keyA, err := issueProviderRefSAKeyNamed(ctx, kc, ownerA.ACR2Token, saID, "c1-link-a", provA, e2eNamespace, "probe", uidAProbe)
	if err != nil {
		return rep, err
	}
	if _, err := issueProviderRefSAKeyNamed(ctx, kc, ownerA.ACR2Token, saID, "c1-link-b", provB, e2eNamespace, "probe", uidBProbe); err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saID, roleReader, "iam.project", prjID); err != nil {
		return rep, err
	}

	// Deploy Pods in parallel on kind-a & kind-b, BOTH using KSA r4/probe!
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = kubeA.deployProbePod(ctx, e2eNamespace, "c1-shared", "probe", provA.AssertionAudience, projectedTokenExpSeconds)
	}()
	go func() {
		defer wg.Done()
		errB = kubeB.deployProbePod(ctx, e2eNamespace, "c1-shared", "probe", provB.AssertionAudience, projectedTokenExpSeconds)
	}()
	wg.Wait()
	if err := errors.Join(errA, errB); err != nil {
		return rep, err
	}
	defer func() {
		_, _ = kubeA.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", "c1-shared", "--force", "--grace-period=0")
		_, _ = kubeB.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", "c1-shared", "--force", "--grace-period=0")
	}()

	// Both clusters exchange and read prjShared; both are denied Update!
	_, exchA, err := exchangeAndAssertProjectGet(ctx, kubeA, "c1-shared", saID, provA.ProviderID, prjID)
	if err != nil {
		return rep, fmt.Errorf("config 1 kind-a initial read: %w", err)
	}
	_, exchB, err := exchangeAndAssertProjectGet(ctx, kubeB, "c1-shared", saID, provB.ProviderID, prjID)
	if err != nil {
		return rep, fmt.Errorf("config 1 kind-b initial read: %w", err)
	}
	rep.InitialReadBothOK = true

	var updA, updB probeProjectUpdateResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-deny-a"}, &updA); err != nil {
		return rep, err
	}
	if err := kubeB.probeCall(ctx, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-deny-b"}, &updB); err != nil {
		return rep, err
	}
	rep.InitialWriteBothDenied = (updA.HTTPStatus == http.StatusForbidden && updB.HTTPStatus == http.StatusForbidden)
	if !rep.InitialWriteBothDenied {
		return rep, fmt.Errorf("config 1 expected initial writes denied, got A=%d B=%d", updA.HTTPStatus, updB.HTTPStatus)
	}
	ownerDesc, err := getProjectDescriptionAsOwner(ctx, kc, ownerA.ACR2Token, prjID)
	if err != nil {
		return rep, err
	}
	rep.OwnerControlReadUnchanged = (ownerDesc == "c1-initial")
	if !rep.OwnerControlReadUnchanged {
		return rep, fmt.Errorf("config 1 owner control read saw unexpected mutation: %q", ownerDesc)
	}

	// Grant updater role on shared SA -> BOTH kind-a AND kind-b gain write access!
	updBindID, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saID, roleUpdater, "iam.project", prjID)
	if err != nil {
		return rep, err
	}
	if _, err := waitForRoleFlipConvergence(ctx, roleFlipConvergenceTimeout, roleFlipPollInterval, true, exchA.JTI,
		func(c context.Context) (bool, error) {
			return kc.internalCheck(c, "service_account:"+saID, "v_update", "project:"+prjID)
		},
		func(c context.Context) (probeProjectUpdateResp, error) {
			var r probeProjectUpdateResp
			e := kubeA.probeCall(c, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-updated-by-a"}, &r)
			return r, e
		}); err != nil {
		return rep, fmt.Errorf("config 1 grant convergence on kind-a: %w", err)
	}
	if _, err := waitForRoleFlipConvergence(ctx, roleFlipConvergenceTimeout, roleFlipPollInterval, true, exchB.JTI,
		func(c context.Context) (bool, error) {
			return kc.internalCheck(c, "service_account:"+saID, "v_update", "project:"+prjID)
		},
		func(c context.Context) (probeProjectUpdateResp, error) {
			var r probeProjectUpdateResp
			e := kubeB.probeCall(c, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-updated-by-b"}, &r)
			return r, e
		}); err != nil {
		return rep, fmt.Errorf("config 1 grant convergence on kind-b: %w", err)
	}
	rep.GrantRolePropagatedBoth = true

	// Revoke updater role -> BOTH return to sustained 403 within strict 5s revoke SLA!
	if err := deleteAccessBinding(ctx, kc, ownerA.ACR2Token, updBindID); err != nil {
		return rep, err
	}
	if _, err := waitForRoleFlipConvergence(ctx, roleRevokeConvergenceTimeout, roleFlipPollInterval, false, exchA.JTI,
		func(c context.Context) (bool, error) {
			return kc.internalCheck(c, "service_account:"+saID, "v_update", "project:"+prjID)
		},
		func(c context.Context) (probeProjectUpdateResp, error) {
			var r probeProjectUpdateResp
			e := kubeA.probeCall(c, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-must-deny-a"}, &r)
			return r, e
		}); err != nil {
		return rep, fmt.Errorf("config 1 revoke convergence on kind-a: %w", err)
	}
	if _, err := waitForRoleFlipConvergence(ctx, roleRevokeConvergenceTimeout, roleFlipPollInterval, false, exchB.JTI,
		func(c context.Context) (bool, error) {
			return kc.internalCheck(c, "service_account:"+saID, "v_update", "project:"+prjID)
		},
		func(c context.Context) (probeProjectUpdateResp, error) {
			var r probeProjectUpdateResp
			e := kubeB.probeCall(c, e2eNamespace, "c1-shared", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c1-must-deny-b"}, &r)
			return r, e
		}); err != nil {
		return rep, fmt.Errorf("config 1 revoke convergence on kind-b: %w", err)
	}
	rep.RevokeRolePropagatedBoth = true

	// Revoke ONLY kind-a link -> kind-a active token & fresh exchange denied, kind-b STILL works!
	var revOp apiOperation
	revCode, revRaw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodDelete,
		kc.publicURL+"/iam/v1/serviceAccounts/"+saID+"/keys/"+keyA, ownerA.ACR2Token, nil, nil, &revOp)
	if err != nil || revCode != http.StatusOK {
		return rep, fmt.Errorf("config 1 SAKey.Revoke HTTP %d: %s (err=%v)", revCode, truncateMsg(revRaw), err)
	}
	if _, err := kc.awaitOp(ctx, ownerA.ACR2Token, revOp); err != nil {
		return rep, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var g probeProjectGetResp
		if err := kubeA.probeCall(ctx, e2eNamespace, "c1-shared", http.MethodPost, "/project-get", map[string]any{"project_id": prjID}, &g); err != nil {
			return rep, err
		}
		if g.HTTPStatus == http.StatusUnauthorized || g.HTTPStatus == http.StatusForbidden {
			rep.RevokeLinkADeniedA = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !rep.RevokeLinkADeniedA {
		return rep, errors.New("config 1: revoked link A was not denied within 5s")
	}
	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeB, "c1-shared", saID, provB.ProviderID, prjID); err != nil {
		return rep, fmt.Errorf("config 1 kind-b failed after revoking link A: %w", err)
	}
	rep.RevokeLinkAPreservedB = true

	// Re-bind link A, prove kind-a succeeds BEFORE Disable(providerA) with a fresh projected JWT
	// past the subject reassignment fence, then disable providerA and prove kind-a active token
	// AND fresh exchange fail while providerB in SAME account stays ACTIVE!
	if _, err := issueProviderRefSAKeyNamed(ctx, kc, ownerA.ACR2Token, saID, "c1-link-a-rebound", provA, e2eNamespace, "probe", uidAProbe); err != nil {
		return rep, err
	}
	time.Sleep(1200 * time.Millisecond)
	const reboundPodName = "c1-shared-rebound"
	if err := kubeA.deployProbePod(ctx, e2eNamespace, reboundPodName, "probe", provA.AssertionAudience, projectedTokenExpSeconds); err != nil {
		return rep, fmt.Errorf("config 1 deploy rebound pod on kind-a: %w", err)
	}
	defer func() {
		_, _ = kubeA.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", reboundPodName, "--force", "--grace-period=0")
	}()
	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeA, reboundPodName, saID, provA.ProviderID, prjID); err != nil {
		return rep, fmt.Errorf("config 1 kind-a rebound link MUST succeed BEFORE Disable(providerA): %w", err)
	}
	rep.RebindLinkASucceededBeforeDisable = true

	gotA, err := getIdentityProviderView(ctx, kc, ownerA.ACR2Token, provA.ProviderID)
	if err != nil {
		return rep, err
	}
	if err := disableIdentityProvider(ctx, kc, ownerA.ACR2Token, provA.ProviderID, gotA.ETag, "e2e-c1-disable-a"); err != nil {
		return rep, fmt.Errorf("config 1 disable providerA: %w", err)
	}
	disableDeadline := time.Now().Add(roleRevokeConvergenceTimeout)
	for time.Now().Before(disableDeadline) {
		var g probeProjectGetResp
		if err := kubeA.probeCall(ctx, e2eNamespace, reboundPodName, http.MethodPost, "/project-get", map[string]any{"project_id": prjID}, &g); err != nil {
			return rep, err
		}
		if g.HTTPStatus == http.StatusUnauthorized || g.HTTPStatus == http.StatusForbidden {
			rep.DisableProviderADeniedActiveA = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !rep.DisableProviderADeniedActiveA {
		return rep, errors.New("config 1: kind-a active token was NOT denied within 5s after Disable(providerA)")
	}
	var postDisableExch probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, reboundPodName, http.MethodPost, "/exchange", map[string]any{"store": false}, &postDisableExch); err != nil {
		return rep, err
	}
	rep.DisableProviderADeniedFreshA = (postDisableExch.HTTPStatus == http.StatusBadRequest || postDisableExch.HTTPStatus == http.StatusUnauthorized)
	if !rep.DisableProviderADeniedFreshA {
		return rep, fmt.Errorf("config 1: kind-a fresh exchange after Disable(providerA) expected 400/401, got HTTP %d", postDisableExch.HTTPStatus)
	}

	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeB, "c1-shared", saID, provB.ProviderID, prjID); err != nil {
		return rep, fmt.Errorf("config 1 kind-b failed after disabling providerA: %w", err)
	}
	rep.DisableProviderAPreservedB = true
	rep.Passed = true
	log.Printf("  ok: Config 1 (1 Account + Shared SA + 2 links, identical iss/sub, rebound pre/post Disable(providerA)) passed completely")
	return rep, nil
}

// runTwoSAsSameAccountConfig2 executes DoD Configuration 2 (kaname#1185 & kaname#1186):
// One Account (Account A) + TWO separate SAs (saRO read-only vs saRW read+update) on
// the exact same Project, using identical iss & sub=system:serviceaccount:r4:probe.
func runTwoSAsSameAccountConfig2(
	ctx context.Context,
	kc *kanameClients,
	ownerA verifiedHumanOwner,
	kubeA, kubeB kubeCluster,
	issA, issB string,
	jwksA, jwksB []byte,
	roleReader, roleUpdater string,
	uidAProbe, uidBProbe string,
) (twoSASameAccountReport, error) {
	var rep twoSASameAccountReport
	prjID, err := createProject(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-c2-two-sa", "c2-initial")
	if err != nil {
		return rep, err
	}
	saRO, err := createServiceAccount(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-c2-sa-ro")
	if err != nil {
		return rep, err
	}
	saRW, err := createServiceAccount(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-c2-sa-rw")
	if err != nil {
		return rep, err
	}
	rep.ProjectID, rep.SAReadOnlyID, rep.SAReadWriteID = prjID, saRO, saRW

	provRO, _, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "c2-kind-a-ro", issA, "c2-ro-src", "e2e-c2-prov-ro")
	if err != nil {
		return rep, err
	}
	provRW, _, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "c2-kind-b-rw", issB, "c2-rw-src", "e2e-c2-prov-rw")
	if err != nil {
		return rep, err
	}
	rep.ProviderROID, rep.ProviderRWID = provRO.ProviderID, provRW.ProviderID

	if _, err := publishManagedJWKS(ctx, kc, ownerA.AccountID, provRO.ProviderID, provRO.PolicyVersion, "c2-ro-src", 0, jwksA); err != nil {
		return rep, err
	}
	if _, err := publishManagedJWKS(ctx, kc, ownerA.AccountID, provRW.ProviderID, provRW.PolicyVersion, "c2-rw-src", 0, jwksB); err != nil {
		return rep, err
	}
	if _, err := issueProviderRefSAKeyNamed(ctx, kc, ownerA.ACR2Token, saRO, "c2-link-ro", provRO, e2eNamespace, "probe", uidAProbe); err != nil {
		return rep, err
	}
	if _, err := issueProviderRefSAKeyNamed(ctx, kc, ownerA.ACR2Token, saRW, "c2-link-rw", provRW, e2eNamespace, "probe", uidBProbe); err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saRO, roleReader, "iam.project", prjID); err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saRW, roleReader, "iam.project", prjID); err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saRW, roleUpdater, "iam.project", prjID); err != nil {
		return rep, err
	}

	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = kubeA.deployProbePod(ctx, e2eNamespace, "c2-ro", "probe", provRO.AssertionAudience, projectedTokenExpSeconds)
	}()
	go func() {
		defer wg.Done()
		errB = kubeB.deployProbePod(ctx, e2eNamespace, "c2-rw", "probe", provRW.AssertionAudience, projectedTokenExpSeconds)
	}()
	wg.Wait()
	if err := errors.Join(errA, errB); err != nil {
		return rep, err
	}
	defer func() {
		_, _ = kubeA.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", "c2-ro", "--force", "--grace-period=0")
		_, _ = kubeB.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", "c2-rw", "--force", "--grace-period=0")
	}()

	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeA, "c2-ro", saRO, provRO.ProviderID, prjID); err != nil {
		return rep, err
	}
	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeB, "c2-rw", saRW, provRW.ProviderID, prjID); err != nil {
		return rep, err
	}
	rep.ROGetStatus = http.StatusOK
	rep.RWGetStatus = http.StatusOK

	// RO attempts Update -> MUST be 403 and independent owner control read confirms unchanged description!
	var roUpd probeProjectUpdateResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "c2-ro", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c2-must-fail"}, &roUpd); err != nil {
		return rep, err
	}
	rep.ROUpdateStatus = roUpd.HTTPStatus
	if roUpd.HTTPStatus != http.StatusForbidden {
		return rep, fmt.Errorf("config 2 saRO Update expected 403, got %d", roUpd.HTTPStatus)
	}
	ownerDesc, err := getProjectDescriptionAsOwner(ctx, kc, ownerA.ACR2Token, prjID)
	if err != nil {
		return rep, err
	}
	rep.OwnerControlUnchangedRO = (ownerDesc == "c2-initial")
	if !rep.OwnerControlUnchangedRO {
		return rep, fmt.Errorf("config 2 owner control read saw unexpected mutation: %q", ownerDesc)
	}

	// RW executes Update -> MUST be 200 and owner readback confirms mutation!
	var rwUpd probeProjectUpdateResp
	if err := kubeB.probeCall(ctx, e2eNamespace, "c2-rw", http.MethodPost, "/project-update", map[string]any{"project_id": prjID, "description": "c2-updated-by-rw"}, &rwUpd); err != nil {
		return rep, err
	}
	rep.RWUpdateStatus = rwUpd.HTTPStatus
	if rwUpd.HTTPStatus != http.StatusOK || !rwUpd.OperationDone || rwUpd.OperationError != 0 {
		return rep, fmt.Errorf("config 2 saRW Update failed: %+v", rwUpd)
	}
	ownerDescAfter, err := getProjectDescriptionAsOwner(ctx, kc, ownerA.ACR2Token, prjID)
	if err != nil {
		return rep, err
	}
	rep.RWMutationReadbackOK = (ownerDescAfter == "c2-updated-by-rw")
	if !rep.RWMutationReadbackOK {
		return rep, fmt.Errorf("config 2 owner readback mismatch: got %q", ownerDescAfter)
	}

	// Match InternalIAMService.Check verdicts for BOTH SAs!
	rep.ROCheckVGet, err = kc.internalCheck(ctx, "service_account:"+saRO, "v_get", "project:"+prjID)
	if err != nil {
		return rep, err
	}
	rep.ROCheckVUpdate, err = kc.internalCheck(ctx, "service_account:"+saRO, "v_update", "project:"+prjID)
	if err != nil {
		return rep, err
	}
	rep.RWCheckVGet, err = kc.internalCheck(ctx, "service_account:"+saRW, "v_get", "project:"+prjID)
	if err != nil {
		return rep, err
	}
	rep.RWCheckVUpdate, err = kc.internalCheck(ctx, "service_account:"+saRW, "v_update", "project:"+prjID)
	if err != nil {
		return rep, err
	}
	if !rep.ROCheckVGet || rep.ROCheckVUpdate || !rep.RWCheckVGet || !rep.RWCheckVUpdate {
		return rep, fmt.Errorf("config 2 Check verdicts mismatch: RO=(%v,%v) RW=(%v,%v)",
			rep.ROCheckVGet, rep.ROCheckVUpdate, rep.RWCheckVGet, rep.RWCheckVUpdate)
	}
	rep.Passed = true
	log.Printf("  ok: Config 2 (1 Account + 2 SAs with distinct roles on same Project) passed completely")
	return rep, nil
}

func issueProviderRefSAKeyNamed(ctx context.Context, kc *kanameClients, bearer, saID, keyName string, issuer issuerCreatedInfo, ns, ksaName, ksaUID string) (string, error) {
	body := buildSAKeyProviderRefBody(issuer, ns, ksaName, ksaUID)
	body.Name = keyName
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/serviceAccounts/"+saID+"/keys", bearer, nil, body, &op)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("SAKey.Issue %q HTTP %d: %s", keyName, code, truncateMsg(raw))
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return "", err
	}
	var resp struct {
		KeyID string `json:"keyId"`
	}
	if err := json.Unmarshal(op.Response, &resp); err != nil {
		return "", err
	}
	code, raw, err = kc.doJSON(ctx, kc.publicHTTP, http.MethodGet, kc.publicURL+"/iam/v1/serviceAccounts/"+url.PathEscape(saID)+"/keys?pageSize=100", bearer, nil, nil, nil)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("SAKey.List after issue HTTP %d (err=%v)", code, err)
	}
	var list iamv1.ListSAKeysResponse
	if err := protojson.Unmarshal(raw, &list); err != nil {
		return "", fmt.Errorf("SAKey.List: %w", err)
	}
	for _, k := range list.GetKeys() {
		if k.GetName() != keyName {
			continue
		}
		ref := k.GetFederatedReference()
		k8s := ref.GetKubernetes()
		want := body.FederatedReference
		if k.GetId() == "" || (resp.KeyID != "" && resp.KeyID != k.GetId()) || k.GetSvaId() != saID || k.GetCredentialKind().String() != body.Kind ||
			ref.GetProviderId() != want.ProviderID || ref.GetPolicyVersion() != want.PolicyVersion || ref.GetPolicyDigest() != want.PolicyDigest || ref.GetSubject() != want.Subject ||
			k8s.GetNamespace() != ns || k8s.GetServiceAccountName() != ksaName || k8s.GetServiceAccountUid() != ksaUID {
			return "", fmt.Errorf("SAKey.List %q: issued key or federated reference mismatch", keyName)
		}
		return k.GetId(), nil
	}
	return "", fmt.Errorf("SAKey.Issue %q succeeded but key not found in List", keyName)
}
