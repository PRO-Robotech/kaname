// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package identity_provider implements the public account-scoped
// IdentityProviderService (WORKLOAD + HUMAN_LOGIN contract without activating
// undelivered kaname#1194 browser login endpoints; kaname#1185, kaname#1186, kaname#1194, ADR-0008).
package identity_provider

import (
	"context"
	"net"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// Store is the persistence port backed by WorkloadFederationRepo on primary PostgreSQL.
type Store interface {
	GetIdentityProviderByID(ctx context.Context, providerID string) (workloadfed.ExternalIssuerDetails, error)
	ListIdentityProviders(ctx context.Context, accountID string, purpose workloadfed.Purpose, pageSize int, pageToken string) ([]workloadfed.ExternalIssuerDetails, string, error)
	LookupExternalIssuerCommandIdempotency(ctx context.Context, accountID, actorUserID string, requestKey [32]byte) (operationID string, requestDigest [32]byte, found bool, err error)
	ExecuteExternalIssuerCommandAtomic(
		ctx context.Context,
		req workloadfed.ExternalIssuerCommandRequest,
		buildResponse func(workloadfed.ExternalIssuerCommandOutcome) (respType string, respData []byte, err error),
	) (outcome workloadfed.ExternalIssuerCommandOutcome, existingOpID string, err error)
	SaveProviderTestResult(ctx context.Context, providerID, accountID, actor string, summary workloadfed.TestSummary) error
}

// AccountReader reads Account metadata (owner_user_id) for authority verification.
type AccountReader interface {
	GetAccountOwner(ctx context.Context, accountID domain.AccountID) (domain.UserID, error)
}

// Freshness reports the latest interactive credential presentation timestamp for a user.
type Freshness interface {
	LastPresentedAt(ctx context.Context, userID domain.UserID) (time.Time, bool, error)
}

// WebAuthnChecker reports whether a user holds at least one registered WebAuthn access key (kaname#1194).
type WebAuthnChecker interface {
	AccessKeyEnrolled(ctx context.Context, userID domain.UserID) (bool, error)
}

// EndpointProber allows tests to inject an isolated dialer for :test HTTPS probes.
type EndpointProber func(
	ctx context.Context,
	issuer, discoveryURL string,
	allowedAlgs []string,
	trust workloadfed.TransportTrust,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (tlsOut, metaOut, keysOut workloadfed.CheckOutcome)
