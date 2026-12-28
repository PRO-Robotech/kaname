// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
)

const (
	stoppedProviderName       = "e2e-stop-native"
	stoppedCompatProviderName = "e2e-stop-account-compat"
)

type compatibilityStopReport struct {
	BinarySHA256                 string `json:"compatible_binary_sha256"`
	SchemaVersion                int64  `json:"schema_version"`
	SameSchemaAfterReturn        bool   `json:"same_schema_after_return"`
	NativeRegistrationStatus     int    `json:"native_registration_http_status"`
	CompatRegistrationStatus     int    `json:"account_registration_http_status"`
	StoppedRegistrationsAbsent   bool   `json:"stopped_registrations_absent"`
	KindAGrantStatus             int    `json:"kind_a_grant_http_status"`
	KindBGrantStatus             int    `json:"kind_b_grant_http_status"`
	KindATokenInStoppedMode      int    `json:"kind_a_old_token_http_status_in_stopped_mode"`
	KindBTokenAfterRevoke        int    `json:"kind_b_old_token_http_status_after_revoke"`
	KindATokenAfterReturn        int    `json:"kind_a_revoked_token_http_status_after_return"`
	KindBTokenAfterReturn        int    `json:"kind_b_old_token_http_status_after_return"`
	RegistrationResumed          bool   `json:"registration_resumed"`
	RevokeAuditEventID           string `json:"revoke_audit_event_id"`
	RevokeInvalidationEventID    string `json:"revoke_invalidation_event_id"`
	RevokeAuditRetainedDelivered bool   `json:"revoke_audit_retained_and_delivered"`
}

func switchKanameProfile(ctx context.Context, kc *kanameClients, switcher, profile string) error {
	// The runner supplies a private helper that restarts Kaname on its test
	// stand. No authentication material is passed to the helper as arguments.
	cmd := exec.CommandContext(ctx, switcher, profile) // #nosec G204 -- stand-local helper created by the E2E runner
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("switch test Kaname to %s: %w", profile, err)
	}
	kc.publicHTTP.CloseIdleConnections()
	kc.serviceHTTP.CloseIdleConnections()
	kc.edgeHTTP.CloseIdleConnections()
	return nil
}

func readMigrationVersion(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var version int64
	err := pool.QueryRow(ctx, `SELECT max(version_id) FROM public.goose_db_version WHERE is_applied`).Scan(&version)
	return version, err
}

func verifyStoppedRegistrations(ctx context.Context, kc *kanameClients, pool *pgxpool.Pool, owner verifiedHumanOwner, issuer string, report *compatibilityStopReport) error {
	for _, req := range []struct {
		method, path string
		body         map[string]any
		responseCode *int
	}{
		{http.MethodPost, "/iam/v1/identityProviders", buildCreateWorkloadIDPBody(owner.AccountID, stoppedProviderName, issuer, stoppedProviderName, stoppedProviderName), &report.NativeRegistrationStatus},
		{http.MethodPatch, "/iam/v1/accounts/" + url.PathEscape(owner.AccountID), buildCreateIssuerBody(stoppedCompatProviderName, issuer, stoppedCompatProviderName, stoppedCompatProviderName), &report.CompatRegistrationStatus},
	} {
		var result struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		status, _, err := kc.doJSON(ctx, kc.publicHTTP, req.method, kc.publicURL+req.path, owner.ACR2Token, nil, req.body, &result)
		if err != nil {
			return err
		}
		if status != http.StatusBadRequest || result.Code != int(codes.FailedPrecondition) || result.Message != "new WORKLOAD identity provider registrations are disabled" {
			return fmt.Errorf("%s %s did not refuse new registration in stopped mode (HTTP %d, RPC code %d)", req.method, req.path, status, result.Code)
		}
		*req.responseCode = status
	}
	var providers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuers WHERE account_id = $1 AND name IN ($2, $3)`,
		owner.AccountID, stoppedProviderName, stoppedCompatProviderName).Scan(&providers); err != nil {
		return err
	}
	if providers != 0 {
		return fmt.Errorf("stopped registration wrote %d providers", providers)
	}
	report.StoppedRegistrationsAbsent = true
	return nil
}

func verifyStoppedGrant(ctx context.Context, cluster kubeCluster) (int, error) {
	var res probeExchangeResp
	if err := cluster.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/exchange", map[string]any{"store": false}, &res); err != nil {
		return 0, err
	}
	if res.HTTPStatus != http.StatusBadRequest || res.ErrorCode != "unsupported_grant_type" {
		return 0, fmt.Errorf("%s new exchange in stopped mode: HTTP %d OAuth %q", cluster.Name, res.HTTPStatus, res.ErrorCode)
	}
	return res.HTTPStatus, nil
}

func checkCompatibilityProjectGet(ctx context.Context, cluster kubeCluster, projectID string, token probeExchangeResp, allowed bool) (probeProjectGetResp, error) {
	var res probeProjectGetResp
	if err := cluster.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": projectID}, &res); err != nil {
		return res, err
	}
	valid := res.ActiveJTI == token.JTI && token.JTI != "" && time.Now().Before(time.Unix(token.EXP, 0))
	if allowed {
		valid = valid && res.HTTPStatus == http.StatusOK && res.ProjectID == projectID
	} else {
		valid = valid && (res.HTTPStatus == http.StatusUnauthorized || res.HTTPStatus == http.StatusForbidden)
	}
	if !valid {
		return res, fmt.Errorf("%s old-token control: expected allowed=%t before expiration on the same token; HTTP %d", cluster.Name, allowed, res.HTTPStatus)
	}
	return res, nil
}

func readStoppedRevocation(ctx context.Context, pool *pgxpool.Pool, accountID, keyID string, report *compatibilityStopReport) error {
	return pool.QueryRow(ctx, `
SELECT e.id, i.event_id
  FROM kaname.audit_outbox e
  JOIN kaname.federation_invalidation_events i ON i.account_id = e.tenant_account_id
   AND i.object_id = e.event_payload->>'credential_id'
   AND i.object_revision::text = e.event_payload->>'object_revision'
 WHERE e.tenant_account_id = $1 AND e.event_type = 'iam.workload_federation.binding_revoked'
   AND i.kind = 'FEDERATION_BINDING_REVOKED' AND i.object_id = $2`,
		accountID, keyID).Scan(&report.RevokeAuditEventID, &report.RevokeInvalidationEventID)
}
