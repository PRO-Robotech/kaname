// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type targetedAuditObservation struct {
	AccountID, ActorID, CredentialID, ProjectID, RevokeOperationID string
	Exchange                                                       probeExchangeResp
	Use, Denial                                                    probeProjectGetResp
	UsedAt, RevokedAt, DeniedAt                                    time.Time
}

// This report links Kaname's primary audit records with actual API observations.
// Project.Get does not emit an audit event of its own for either result.
type targetedAuditChain struct {
	AccountID           string    `json:"account_id"`
	JTI                 string    `json:"jti"`
	ProjectID           string    `json:"project_id"`
	CredentialID        string    `json:"credential_id"`
	ExchangeEventID     string    `json:"exchange_event_id"`
	ExchangeReceiptID   string    `json:"exchange_receipt_id"`
	UsedAt              time.Time `json:"used_at"`
	UseStatus           int       `json:"use_http_status"`
	RevokeOperationID   string    `json:"revoke_operation_id"`
	RevokeEventID       string    `json:"revoke_event_id"`
	RevokeReceiptID     string    `json:"revoke_receipt_id"`
	InvalidationEventID string    `json:"invalidation_event_id"`
	DeniedAt            time.Time `json:"denied_at"`
	DenialStatus        int       `json:"denial_http_status"`
	ReaderAVisible      int       `json:"reader_a_visible_events"`
	ReaderBVisible      int       `json:"reader_b_visible_events"`
	CrossReadsDenied    bool      `json:"cross_account_reads_denied"`
}

type sourceAuditRow struct {
	event     auditdelivery.Record
	receiptID string
	payload   struct {
		Actor            string `json:"actor"`
		ActorID          string `json:"actor_id"`
		CredentialID     string `json:"credential_id"`
		ServiceAccountID string `json:"sva_id"`
		ProviderID       string `json:"provider_id"`
		PolicyVersion    int64  `json:"policy_version"`
		KeysetGeneration int64  `json:"keyset_generation"`
		SourceKeyID      string `json:"source_key_id"`
		IssuedAudience   string `json:"issued_aud"`
		Outcome          string `json:"outcome"`
		ObjectRevision   int64  `json:"object_revision"`
	}
}

func loadSourceAuditRow(ctx context.Context, pool *pgxpool.Pool, eventType, field, value string) (sourceAuditRow, error) {
	rows, err := pool.Query(ctx, `
SELECT e.id, COALESCE(e.tenant_account_id, ''), e.created_at, e.event_payload,
       d.status, d.receipt_id, d.receipt_stream, d.receipt_checksum, d.sent_at
  FROM kaname.audit_outbox e
  JOIN kaname.audit_outbox_sink_deliveries d ON d.event_id = e.id AND d.sink_name = $1
 WHERE e.event_type = $2 AND e.event_payload->>($3::text) = $4`, auditdelivery.DefaultSIEMSinkName, eventType, field, value)
	if err != nil {
		return sourceAuditRow{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return sourceAuditRow{}, err
		}
		return sourceAuditRow{}, fmt.Errorf("missing delivered %s for %s=%s", eventType, field, value)
	}
	var result sourceAuditRow
	var raw []byte
	var deliveryStatus, stream, checksum string
	var acceptedAt *time.Time
	result.event.EventType = eventType
	if err := rows.Scan(&result.event.EventID, &result.event.TenantAccountID, &result.event.CreatedAt, &raw,
		&deliveryStatus, &result.receiptID, &stream, &checksum, &acceptedAt); err != nil {
		return sourceAuditRow{}, err
	}
	if rows.Next() {
		return sourceAuditRow{}, fmt.Errorf("multiple %s rows for %s=%s", eventType, field, value)
	}
	if err := rows.Err(); err != nil {
		return sourceAuditRow{}, err
	}
	if err := json.Unmarshal(raw, &result.payload); err != nil {
		return sourceAuditRow{}, err
	}
	if err := json.Unmarshal(raw, &result.event.Payload); err != nil {
		return sourceAuditRow{}, err
	}
	wantChecksum, err := auditdelivery.ComputeEventChecksumSHA256(result.event)
	if err != nil {
		return sourceAuditRow{}, err
	}
	if deliveryStatus != "sent" || acceptedAt == nil || result.receiptID == "" || stream != "kaname-iam-audit-v1" || checksum != wantChecksum {
		return sourceAuditRow{}, fmt.Errorf("unverified durable receipt for source event %s", result.event.EventID)
	}
	return result, nil
}

// Call after the live PG-to-SIEM reconciliation, which also verifies the same
// receipt IDs and checksums on the receiver side.
func verifyTargetedAuditChain(ctx context.Context, pgDSN string, o targetedAuditObservation) (targetedAuditChain, error) {
	if o.Exchange.JTI == "" || o.Use.ActiveJTI != o.Exchange.JTI || o.Denial.ActiveJTI != o.Exchange.JTI ||
		o.Use.HTTPStatus != http.StatusOK || o.Use.ProjectID != o.ProjectID ||
		(o.Denial.HTTPStatus != http.StatusUnauthorized && o.Denial.HTTPStatus != http.StatusForbidden) ||
		!o.UsedAt.Before(o.RevokedAt) || o.DeniedAt.Before(o.RevokedAt) || !o.DeniedAt.Before(time.Unix(o.Exchange.EXP, 0)) {
		return targetedAuditChain{}, fmt.Errorf("inconsistent Project.Get use/denial observations for exchanged JTI %s", o.Exchange.JTI)
	}
	pool, err := pgxpool.New(ctx, pgDSN)
	if err != nil {
		return targetedAuditChain{}, err
	}
	defer pool.Close()

	exchange, err := loadSourceAuditRow(ctx, pool, "iam.workload_federation.token_exchanged", "jti", o.Exchange.JTI)
	if err != nil {
		return targetedAuditChain{}, err
	}
	revoke, err := loadSourceAuditRow(ctx, pool, "iam.workload_federation.binding_revoked", "credential_id", o.CredentialID)
	if err != nil {
		return targetedAuditChain{}, err
	}
	e, r := exchange.payload, revoke.payload
	if exchange.event.TenantAccountID != o.AccountID || revoke.event.TenantAccountID != o.AccountID ||
		e.CredentialID != o.CredentialID || e.ServiceAccountID != o.Exchange.Subject || e.ActorID != o.Exchange.Subject ||
		e.ProviderID != o.Exchange.FedProvider || e.PolicyVersion != o.Exchange.FedPolicyVersion ||
		e.SourceKeyID != o.Exchange.FedSourceKeyID || e.KeysetGeneration < 1 || !slices.Contains(o.Exchange.Audience, e.IssuedAudience) || e.Outcome != "accepted" ||
		r.Actor != o.ActorID || r.ProviderID != e.ProviderID || r.ServiceAccountID != e.ServiceAccountID || r.PolicyVersion != e.PolicyVersion ||
		!exchange.event.CreatedAt.Before(revoke.event.CreatedAt) {
		return targetedAuditChain{}, fmt.Errorf("primary exchange %s and revocation %s do not describe the same chain", exchange.event.EventID, revoke.event.EventID)
	}
	var invalidationID string
	if err := pool.QueryRow(ctx, `SELECT event_id FROM kaname.federation_invalidation_events
 WHERE kind = 'FEDERATION_BINDING_REVOKED' AND account_id = $1 AND object_id = $2 AND object_revision = $3`,
		o.AccountID, o.CredentialID, r.ObjectRevision).Scan(&invalidationID); err != nil {
		return targetedAuditChain{}, fmt.Errorf("match invalidation to binding revocation: %w", err)
	}
	var metadata []byte
	if err := pool.QueryRow(ctx, `SELECT metadata_data FROM kaname.operations
 WHERE id = $1 AND account_id = $2 AND principal_id = $3 AND done AND error_code IS NULL
   AND metadata_type = 'type.googleapis.com/kaname.cloud.iam.v1.RevokeSAKeyMetadata'`, o.RevokeOperationID, o.AccountID, o.ActorID).Scan(&metadata); err != nil {
		return targetedAuditChain{}, fmt.Errorf("load completed SAKey.Revoke operation: %w", err)
	}
	var operation iamv1.RevokeSAKeyMetadata
	if err := proto.Unmarshal(metadata, &operation); err != nil {
		return targetedAuditChain{}, err
	}
	if operation.GetKeyId() != o.CredentialID || operation.GetServiceAccountId() != o.Exchange.Subject {
		return targetedAuditChain{}, fmt.Errorf("operation %s refers to another binding", o.RevokeOperationID)
	}
	return targetedAuditChain{
		AccountID: o.AccountID, JTI: o.Exchange.JTI, ProjectID: o.ProjectID, CredentialID: o.CredentialID,
		ExchangeEventID: exchange.event.EventID, ExchangeReceiptID: exchange.receiptID, UsedAt: o.UsedAt, UseStatus: o.Use.HTTPStatus,
		RevokeOperationID: o.RevokeOperationID, RevokeEventID: revoke.event.EventID, RevokeReceiptID: revoke.receiptID,
		InvalidationEventID: invalidationID, DeniedAt: o.DeniedAt, DenialStatus: o.Denial.HTTPStatus,
	}, nil
}

func verifyTargetedAuditReaders(ctx context.Context, kc *kanameClients, readerPort uint, accountB string, chain *targetedAuditChain) error {
	// The driver provisions these readers only for the local receiver.
	endpoint := fmt.Sprintf("https://127.0.0.1:%d/v1/siem/events", readerPort)
	newReader := func(account string) (string, error) {
		var result struct {
			Token string `json:"reader_token"`
		}
		code, _, err := kc.doJSON(ctx, kc.sinkHTTP, http.MethodPost, kc.sinkURL+"/siem/readers", "", nil,
			map[string]string{"tenant_account_id": account}, &result)
		if err != nil || code != http.StatusOK || result.Token == "" {
			return "", fmt.Errorf("provision SIEM reader for %s: HTTP %d, error %v", account, code, err)
		}
		return result.Token, nil
	}

	tokenA, err := newReader(chain.AccountID)
	if err != nil {
		return err
	}
	tokenB, err := newReader(accountB)
	if err != nil {
		return err
	}
	if tokenA == tokenB {
		return fmt.Errorf("SIEM reader credentials must be distinct")
	}
	wantReceipts := map[string]string{chain.ExchangeEventID: chain.ExchangeReceiptID, chain.RevokeEventID: chain.RevokeReceiptID}
	for _, reader := range []struct {
		account, foreign, token string
		ownsChain               bool
	}{{chain.AccountID, accountB, tokenA, true}, {accountB, chain.AccountID, tokenB, false}} {
		var result struct {
			Events []struct {
				sinkStatsEvent
				Payload struct {
					CredentialID string `json:"credential_id"`
					JTI          string `json:"jti"`
				} `json:"payload"`
			} `json:"events"`
		}
		code, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet, endpoint, reader.token, nil, nil, &result)
		if err != nil || code != http.StatusOK || len(result.Events) == 0 {
			return fmt.Errorf("read durable events as %s: HTTP %d, error %v", reader.account, code, err)
		}
		seen := make(map[string]bool)
		for _, ev := range result.Events {
			if ev.TenantAccountID != reader.account {
				return fmt.Errorf("SIEM reader %s can see event %s from %s", reader.account, ev.EventID, ev.TenantAccountID)
			}
			if receipt, inChain := wantReceipts[ev.EventID]; inChain {
				if !reader.ownsChain || receipt != ev.ReceiptID || ev.Payload.CredentialID != chain.CredentialID ||
					(ev.EventID == chain.ExchangeEventID && ev.Payload.JTI != chain.JTI) {
					return fmt.Errorf("SIEM reader %s received an unexpected chain receipt for %s", reader.account, ev.EventID)
				}
				seen[ev.EventID] = true
			}
		}
		if reader.ownsChain {
			if len(seen) != len(wantReceipts) {
				return fmt.Errorf("account A reader is missing an exchanged or revoked chain event")
			}
			chain.ReaderAVisible = len(result.Events)
		} else {
			chain.ReaderBVisible = len(result.Events)
		}
		foreignScope := url.Values{"tenant_account_id": {reader.foreign}}
		code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet, endpoint+"?"+foreignScope.Encode(), reader.token, nil, nil, nil)
		if err != nil || code != http.StatusForbidden || len(raw) != 0 {
			return fmt.Errorf("SIEM reader %s did not receive an empty denial for another account: HTTP %d, error %v", reader.account, code, err)
		}
	}
	chain.CrossReadsDenied = true
	return nil
}
