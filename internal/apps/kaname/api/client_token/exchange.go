// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package client_token

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/audiencepolicy"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// WorkloadVerifier validates an inbound RFC 8693 subject_token locally without
// making outbound network calls.
type WorkloadVerifier interface {
	VerifySubjectToken(ctx context.Context, rawJWT string) (workloadfed.VerifiedExchange, error)
}

// WorkloadConfirmer re-confirms the active trust chain on primary PostgreSQL
// under canonical locks and atomically commits the mandatory audit_outbox record
// before any minted JWT is released to the caller.
type WorkloadConfirmer interface {
	ConfirmExchangeAndAudit(ctx context.Context, req workloadfed.ConfirmExchangeRequest) error
}

// WorkloadExchangeConfig configures the R4 RFC 8693 workload token exchange lane.
type WorkloadExchangeConfig struct {
	AllowedAudiences []string
	TokenTTL         time.Duration
	Clock            func() time.Time
}

// WorkloadExchangeInput carries the parsed, allowlisted RFC 8693 exchange request.
type WorkloadExchangeInput struct {
	SubjectToken      string
	RequestedAudience string
	Confirmation      *tokensigner.Confirmation
}

// WorkloadExchangeOutput is the RFC 8693 bearer access-token response payload.
type WorkloadExchangeOutput struct {
	AccessToken     string
	IssuedTokenType string
	TokenType       string
	ExpiresIn       int
}

// WorkloadExchangeUseCase implements the R4 workload federation token exchange
// flow: local JWT verification -> single-target audience narrowing -> TTL/exp
// clamping -> single-source SA claims + R4 origin claims -> in-memory signing ->
// primary PG re-confirmation + atomic audit commit -> token release.
type WorkloadExchangeUseCase struct {
	cfg       WorkloadExchangeConfig
	verifier  WorkloadVerifier
	signer    Signer
	claims    ClaimSource
	confirmer WorkloadConfirmer
}

// NewWorkloadExchange builds a WorkloadExchangeUseCase with strict fail-closed
// dependency validation.
func NewWorkloadExchange(
	cfg WorkloadExchangeConfig,
	verifier WorkloadVerifier,
	signer Signer,
	claims ClaimSource,
	confirmer WorkloadConfirmer,
) (*WorkloadExchangeUseCase, error) {
	switch {
	case len(cfg.AllowedAudiences) == 0:
		return nil, fmt.Errorf("client_token: workload exchange allowed audiences must be declared")
	case cfg.TokenTTL <= 0:
		return nil, fmt.Errorf("client_token: workload exchange token TTL must be positive")
	case cfg.TokenTTL > tokenpolicy.MaxTokenTTL:
		return nil, fmt.Errorf("client_token: workload exchange token TTL %s exceeds platform ceiling %s",
			cfg.TokenTTL, tokenpolicy.MaxTokenTTL)
	case cfg.Clock == nil:
		return nil, fmt.Errorf("client_token: workload exchange clock is required")
	case verifier == nil:
		return nil, fmt.Errorf("client_token: workload verifier is required")
	case signer == nil:
		return nil, fmt.Errorf("client_token: workload exchange signer is required")
	case claims == nil:
		return nil, fmt.Errorf("client_token: workload exchange claim source is required")
	case confirmer == nil:
		return nil, fmt.Errorf("client_token: workload exchange primary confirmer is required")
	}
	return &WorkloadExchangeUseCase{
		cfg:       cfg,
		verifier:  verifier,
		signer:    signer,
		claims:    claims,
		confirmer: confirmer,
	}, nil
}

// Exchange executes one R4 RFC 8693 workload token exchange.
//
// The minted JWT is held strictly in memory until ConfirmExchangeAndAudit
// commits on primary PostgreSQL; any revocation race, deadline expiry, or audit
// commit failure withholds the token.
func (u *WorkloadExchangeUseCase) Exchange(
	ctx context.Context,
	in WorkloadExchangeInput,
) (WorkloadExchangeOutput, clientassertion.Outcome, time.Duration, error) {
	// 1. Verify subject_token locally (no outbound network calls).
	verified, err := u.verifier.VerifySubjectToken(ctx, in.SubjectToken)
	if err != nil {
		outcome := verified.Outcome
		if outcome == "" {
			outcome = clientassertion.OutcomeMalformedSerialization
		}
		return WorkloadExchangeOutput{}, outcome, verified.RetryAfter, err
	}

	// 2. Single-target output audience narrowing: Landing ∩ DeclaredAudiences.
	aud, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
		Landing:  u.cfg.AllowedAudiences,
		Declared: verified.DeclaredAudiences,
		Subject:  verified.Binding.CredentialID,
	}, in.RequestedAudience)
	if err != nil {
		return WorkloadExchangeOutput{}, clientassertion.OutcomeTargetAmbiguous, 0,
			fmt.Errorf("client_token: workload exchange target audience: %w", err)
	}

	// 3. Clamp lifetime to min(5m, installation TokenTTL, policy EffectiveMaxTTL)
	// and never exceed verified.NotAfter (earliest chain deadline).
	now := u.cfg.Clock().UTC()
	ttl := u.cfg.TokenTTL
	if ttl > workloadfed.MaxWorkloadAccessTokenTTL {
		ttl = workloadfed.MaxWorkloadAccessTokenTTL
	}
	if verified.EffectiveMaxTTL > 0 && verified.EffectiveMaxTTL < ttl {
		ttl = verified.EffectiveMaxTTL
	}
	remaining := verified.NotAfter.Sub(now)
	if remaining <= 0 {
		return WorkloadExchangeOutput{}, clientassertion.OutcomeExpired, 0,
			fmt.Errorf("client_token: workload exchange chain deadline elapsed")
	}
	if remaining < ttl {
		ttl = remaining
	}

	// 4. Assemble standard SA claims + signed R4 origin claims from the single
	// claim assembly source (TokenEnrichmentService). External groups/scopes are
	// never copied.
	assertionClient := domain.AssertionClient{
		ID:          verified.Binding.CredentialID,
		Kind:        domain.AssertionClientServiceAccount,
		OwnerID:     verified.Binding.SvaID,
		OwnerActive: true,
	}
	claims, _, err := u.claims.ClaimsForAssertionClient(ctx, assertionClient, service.TokenHookContext{
		CnfJkt:     confirmationJKT(in.Confirmation),
		CnfX5tS256: confirmationX5T(in.Confirmation),
		Federation: &service.WorkloadFederationClaims{
			Mode:          workloadfed.ModeR4ProviderRef,
			ProviderID:    verified.Provider.ID,
			PolicyVersion: verified.Policy.Version,
			SourceKeyID:   verified.Key.ID,
		},
	})
	if err != nil {
		if errors.Is(err, service.ErrServiceAccountDisabled) {
			return WorkloadExchangeOutput{}, clientassertion.OutcomeOwnerNotActive, 0,
				fmt.Errorf("client_token: workload exchange service account disabled: %w", err)
		}
		return WorkloadExchangeOutput{}, clientassertion.OutcomeIssuanceFailed, 0,
			fmt.Errorf("client_token: workload exchange claims: %w", err)
	}
	if claimAcc, _ := claims[domain.ClaimAccountID].(string); claimAcc != verified.Binding.AccountID {
		return WorkloadExchangeOutput{}, clientassertion.OutcomeIssuanceFailed, 0,
			fmt.Errorf("client_token: workload exchange account boundary mismatch")
	}

	// 5. Sign token in memory with a distinct internal jti and strict NotAfter.
	tok, err := u.signer.Sign(ctx, tokensigner.Request{
		Subject:      verified.Binding.SvaID,
		Audience:     []string{aud},
		TokenType:    tokenpolicy.TokenTypeAccess,
		TTL:          ttl,
		NotAfter:     verified.NotAfter,
		Confirmation: in.Confirmation,
		Claims:       claims,
	})
	if err != nil {
		if errors.Is(err, tokensigner.ErrExpiryRequired) {
			return WorkloadExchangeOutput{}, clientassertion.OutcomeExpired, 0,
				fmt.Errorf("client_token: workload exchange remaining lifetime below 1s: %w", err)
		}
		return WorkloadExchangeOutput{}, clientassertion.OutcomeIssuanceFailed, 0,
			fmt.Errorf("client_token: workload exchange sign: %w", err)
	}
	expiresIn := int(tok.ExpiresAt.Sub(tok.IssuedAt).Seconds())
	if expiresIn <= 0 {
		return WorkloadExchangeOutput{}, clientassertion.OutcomeExpired, 0,
			fmt.Errorf("client_token: workload exchange produced non-positive expires_in")
	}

	// 6. Primary PG re-confirmation under canonical locks + mandatory atomic
	// audit_outbox commit BEFORE returning the signed JWT.
	err = u.confirmer.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:           verified.Binding.AccountID,
		ProviderID:          verified.Provider.ID,
		PolicyVersion:       verified.Policy.Version,
		PolicyDigest:        verified.Policy.Digest,
		Profile:             verified.Provider.Profile,
		Iori:                verified.Binding.ProfileConstraints.Iori,
		KeysetGeneration:    verified.Snapshot.Generation,
		SourceKeyID:         verified.Key.ID,
		SourceKeyThumbprint: verified.Key.ThumbprintSHA256,
		CredentialID:        verified.Binding.CredentialID,
		SvaID:               verified.Binding.SvaID,
		SubjectHash:         workloadfed.HashSubject(verified.Provider.ID, verified.Binding.Subject),
		SubjectIAT:          verified.SubjectIAT,
		SubjectEXP:          verified.SubjectEXP,
		MintedJTI:           tok.JTI,
		RequestedAudience:   in.RequestedAudience,
		IssuedAudience:      aud,
		ExpiresAt:           tok.ExpiresAt,
		ExternalJTI:         verified.ExternalJTI,
	})
	if err != nil {
		switch {
		case errors.Is(err, workloadfed.ErrKeyMaterialRevoked):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeKeyRevoked, 0, err
		case errors.Is(err, workloadfed.ErrSnapshotStale):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeSnapshotStale, 0, err
		case errors.Is(err, workloadfed.ErrReassignmentFenced):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeReassignmentFenced, 0, err
		case errors.Is(err, workloadfed.ErrExchangeExpired):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeExpired, 0, err
		case errors.Is(err, workloadfed.ErrEnrollmentInvalid):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeProfileClaimMismatch, 0, err
		case errors.Is(err, workloadfed.ErrPolicyDigestMismatch),
			errors.Is(err, workloadfed.ErrChainInactive):
			return WorkloadExchangeOutput{}, clientassertion.OutcomeOwnerNotActive, 0, err
		default:
			return WorkloadExchangeOutput{}, clientassertion.OutcomeIssuanceFailed, 0,
				fmt.Errorf("client_token: workload exchange primary confirmation/audit failed: %w", err)
		}
	}

	return WorkloadExchangeOutput{
		AccessToken:     tok.Token,
		IssuedTokenType: workloadfed.TokenTypeAccessToken,
		TokenType:       "Bearer",
		ExpiresIn:       expiresIn,
	}, clientassertion.OutcomeAccepted, 0, nil
}
