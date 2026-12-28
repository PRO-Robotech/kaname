// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command e2e-driver orchestrates the full live R4 two-cluster kind E2E test
// against one production-posture Kaname instance and writes a sanitized JSON
// and Markdown proof report (PRO-Robotech/kaname#1185, PRO-Robotech/kaname#1186).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	e2eNamespace                 = "r4"
	projectedTokenExpSeconds     = 600 // Kubernetes minimum projected token TTL (rotates ~80% = ~480s).
	kanameAudience               = "https://kaname.local"
	publisherSPIFFE              = "spiffe://kaname.local/ns/kaname/sa/kaname"
	interactiveRedirectURI       = "https://api.kacho.local/auth/callback"
	roleFlipConvergenceTimeout   = 15 * time.Second
	roleRevokeConvergenceTimeout = 5 * time.Second
	roleFlipPollInterval         = 150 * time.Millisecond
)

var (
	secretJWTRE     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	secretPrivKeyRE = regexp.MustCompile(`BEGIN [A-Z0-9 ]*PRIVATE KEY`)
	secretBearerRE  = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._-]{16,}`)
)

type probeTokenMeta struct {
	SHA256Prefix string   `json:"sha256_prefix"`
	Issuer       string   `json:"iss"`
	Subject      string   `json:"sub"`
	Audience     []string `json:"aud"`
	IAT          int64    `json:"iat"`
	EXP          int64    `json:"exp"`
	K8sNamespace string   `json:"k8s_namespace"`
	K8sSAName    string   `json:"k8s_sa_name"`
	K8sSAUID     string   `json:"k8s_sa_uid"`
}

type probeExchangeResp struct {
	HTTPStatus         int      `json:"http_status"`
	ErrorCode          string   `json:"error_code"`
	ErrorDescription   string   `json:"error_description"`
	ProjectedSHA256    string   `json:"projected_sha256_prefix"`
	AccessSHA256Prefix string   `json:"access_sha256_prefix"`
	TokenType          string   `json:"token_type"`
	IssuedTokenType    string   `json:"issued_token_type"`
	ExpiresIn          int      `json:"expires_in"`
	JTI                string   `json:"jti"`
	Subject            string   `json:"sub"`
	PrincipalType      string   `json:"principal_type"`
	Audience           []string `json:"aud"`
	EXP                int64    `json:"exp"`
	FedMode            string   `json:"kaname_fed_mode"`
	FedProvider        string   `json:"kaname_fed_provider"`
	FedPolicyVersion   int64    `json:"kaname_fed_policy_version"`
	FedSourceKeyID     string   `json:"kaname_fed_source_key_id"`
}

type probeProjectGetResp struct {
	HTTPStatus  int    `json:"http_status"`
	ProjectID   string `json:"project_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ActiveJTI   string `json:"active_jti"`
	ErrorMsg    string `json:"error_message"`
}

type probeProjectUpdateResp struct {
	HTTPStatus     int    `json:"http_status"`
	OperationID    string `json:"operation_id"`
	OperationDone  bool   `json:"operation_done"`
	OperationError int    `json:"operation_error_code"`
	ActiveJTI      string `json:"active_jti"`
	ErrorMsg       string `json:"error_message"`
}

type probeTransportNegResp struct {
	Rejected   bool   `json:"rejected"`
	HTTPStatus int    `json:"http_status"`
	ErrClass   string `json:"err_class"`
}

type matrixRow struct {
	Caller         string `json:"caller"`
	TargetProject  string `json:"target_project"`
	GetHTTPStatus  int    `json:"get_http_status"`
	GetExpected    string `json:"get_expected"`
	UpdHTTPStatus  int    `json:"update_http_status"`
	UpdExpected    string `json:"update_expected"`
	CheckVGet      bool   `json:"internal_check_v_get"`
	CheckVUpdate   bool   `json:"internal_check_v_update"`
	MutationProven string `json:"mutation_proven"`
}

type rotationSample struct {
	Version      string `json:"version"`
	ObservedAt   string `json:"observed_at"`
	TokenSHA256  string `json:"projected_sha256_prefix"`
	IAT          int64  `json:"iat"`
	EXP          int64  `json:"exp"`
	ExchangedJTI string `json:"exchanged_jti"`
	ProjectGetOK bool   `json:"project_get_ok"`
}

type roleFlipObservation struct {
	Attempt        int    `json:"attempt"`
	ElapsedMs      int64  `json:"elapsed_ms"`
	CheckAllowed   bool   `json:"check_allowed"`
	UpdateCalled   bool   `json:"update_called"`
	HTTPStatus     int    `json:"http_status"`
	OperationDone  bool   `json:"operation_done"`
	OperationError int    `json:"operation_error_code"`
	ActiveJTI      string `json:"active_jti"`
}

type e2eReport struct {
	StartedAt           string   `json:"started_at"`
	CompletedAt         string   `json:"completed_at"`
	DurationSeconds     int64    `json:"duration_seconds"`
	GitSHA              string   `json:"git_sha"`
	KanameBinarySHA256  string   `json:"kaname_binary_sha256"`
	MigratorBinSHA256   string   `json:"migrator_binary_sha256"`
	KindVersion         string   `json:"kind_version"`
	KindAVersion        string   `json:"kind_a_server_version"`
	KindBVersion        string   `json:"kind_b_server_version"`
	KindAOIDCIssuer     string   `json:"kind_a_oidc_issuer"`
	KindBOIDCIssuer     string   `json:"kind_b_oidc_issuer"`
	IdenticalIssuer     bool     `json:"identical_oidc_issuer"`
	KindAKeyThumbprints []string `json:"kind_a_jwk_thumbprints"`
	KindBKeyThumbprints []string `json:"kind_b_jwk_thumbprints"`
	DisjointClusterKeys bool     `json:"disjoint_cluster_keys"`

	AccountAID        string `json:"account_a_id"`
	AccountBID        string `json:"account_b_id"`
	ProjectAID        string `json:"project_a_id"`
	ProjectBID        string `json:"project_b_id"`
	ServiceAccountAID string `json:"sa_a_id"`
	ServiceAccountBID string `json:"sa_b_id"`
	ProviderAID       string `json:"provider_a_id"`
	ProviderBID       string `json:"provider_b_id"`
	AudienceA         string `json:"assertion_audience_a"`
	AudienceB         string `json:"assertion_audience_b"`
	DistinctAudiences bool   `json:"distinct_assertion_audiences"`

	IdempotencyReplaySameOp     bool  `json:"idempotency_replay_same_op"`
	IdempotencyConflict409      bool  `json:"idempotency_conflict_rejected"`
	CrossTenantIssuerReadDenied bool  `json:"cross_tenant_issuer_read_denied"`
	UnreadySAKeyIssueRefused    bool  `json:"unready_sa_key_issue_refused"`
	ManagedPushGenA             int64 `json:"managed_push_gen_a"`
	ManagedPushGenB             int64 `json:"managed_push_gen_b"`
	AccountGetActiveBindingsA   int64 `json:"account_get_active_bindings_a"`
	AccountGetActiveBindingsB   int64 `json:"account_get_active_bindings_b"`

	IdentityProviderContract identityProviderContractReport `json:"identity_provider_contract"`
	Config1SharedSA          sharedSAConfigReport           `json:"config1_shared_sa"`
	Config2TwoSAs            twoSASameAccountReport         `json:"config2_two_sas_same_account"`

	ProjectMatrix []matrixRow `json:"project_matrix"`

	LiveRoleFlip struct {
		SameActiveJTI              string                `json:"same_active_jti"`
		ConvergenceTimeoutMs       int64                 `json:"convergence_timeout_ms"`
		RevokeTimeoutMs            int64                 `json:"revoke_timeout_ms"`
		BeforeGrantCheckAllowed    bool                  `json:"before_grant_check_allowed"`
		BeforeGrantStatus          int                   `json:"before_grant_status"`
		BeforeGrantDescUnchanged   bool                  `json:"before_grant_desc_unchanged"`
		GrantConvergenceMs         int64                 `json:"grant_convergence_ms"`
		GrantAttempts              int                   `json:"grant_attempts"`
		GrantObservations          []roleFlipObservation `json:"grant_observations"`
		AfterGrantCheckAllowed     bool                  `json:"after_grant_check_allowed"`
		AfterGrantStatus           int                   `json:"after_grant_status"`
		AfterGrantDescRead         string                `json:"after_grant_desc_readback"`
		RevokeConvergenceMs        int64                 `json:"revoke_convergence_ms"`
		RevokeCheckDeniedMs        int64                 `json:"revoke_check_denied_ms"`
		RevokeDirectUpdateDeniedMs int64                 `json:"revoke_direct_update_denied_ms"`
		RevokeAttempts             int                   `json:"revoke_attempts"`
		RevokeObservations         []roleFlipObservation `json:"revoke_observations"`
		AfterDeleteCheckAllowed    bool                  `json:"after_delete_check_allowed"`
		AfterDeleteStatus          int                   `json:"after_delete_status"`
		AfterDeleteDescUnchanged   bool                  `json:"after_delete_desc_unchanged"`
		ReadStillAllowed           bool                  `json:"read_still_allowed"`
		KindBUnaffected            bool                  `json:"kind_b_unaffected"`
	} `json:"live_role_flip"`

	NegativeChecks struct {
		CrossAudienceARejected bool   `json:"cross_audience_a_rejected"`
		CrossAudienceBRejected bool   `json:"cross_audience_b_rejected"`
		UnboundKSARejected     bool   `json:"unbound_ksa_rejected"`
		UntrustedTLSRejected   bool   `json:"untrusted_tls_rejected"`
		RedirectRefused        bool   `json:"redirect_refused"`
		RedirectCapturedHits   int64  `json:"redirect_captured_hits"`
		ReplayRetryDistinctJTI bool   `json:"replay_retry_distinct_jti"`
		RecreatedKSARejected   bool   `json:"recreated_ksa_rejected"`
		RecreatedOldUID        string `json:"recreated_old_uid"`
		RecreatedNewUID        string `json:"recreated_new_uid"`
		PodRestartRecovered    bool   `json:"pod_restart_recovered"`
	} `json:"negative_and_resilience_checks"`

	RotationsKindA []rotationSample `json:"rotations_kind_a"`
	RotationsKindB []rotationSample `json:"rotations_kind_b"`

	CompatibilityStop  *compatibilityStopReport `json:"compatibility_stop,omitempty"`
	TargetedAuditChain targetedAuditChain       `json:"targeted_audit_chain"`
	TargetedRevocation struct {
		RevokedKeyID                   string `json:"revoked_key_id"`
		ActiveJTIBeforeRevoke          string `json:"active_jti_before_revoke"`
		PreRevokeProjectedSHA256       string `json:"pre_revoke_projected_sha256_prefix"`
		PreRevokeProjectedIAT          int64  `json:"pre_revoke_projected_iat"`
		PostRevokeFreshProjectedSHA256 string `json:"post_revoke_fresh_projected_sha256_prefix"`
		PostRevokeFreshProjectedIAT    int64  `json:"post_revoke_fresh_projected_iat"`
		RevokeCommittedAt              string `json:"revoke_committed_at"`
		DeniedAt                       string `json:"denied_at"`
		CommitToDenyMs                 int64  `json:"commit_to_deny_ms"`
		ActiveTokenHTTPStatus          int    `json:"active_token_http_status"`
		FreshExchangeDenied            bool   `json:"fresh_exchange_denied"`
		ControlSiblingAllowed          bool   `json:"control_sibling_same_sa_allowed"`
		KindBProbeAllowed              bool   `json:"kind_b_probe_allowed"`
	} `json:"targeted_revocation"`

	SIEMDelivery struct {
		UniqueEventsDelivered   int      `json:"unique_events_delivered"`
		WALRowsPersisted        int      `json:"wal_rows_persisted"`
		LogicalDuplicates       int      `json:"logical_duplicates"`
		Injected503Count        int      `json:"injected_503_count"`
		RawSecretMatches        int      `json:"raw_secret_matches"`
		ObservedEventTypes      []string `json:"observed_event_types"`
		AccountAEventCount      int      `json:"account_a_event_count"`
		AccountBEventCount      int      `json:"account_b_event_count"`
		PGOutboxTotal           int      `json:"pg_outbox_total"`
		PGSIEMSent              int      `json:"pg_siem_sent"`
		PGSIEMPending           int      `json:"pg_siem_pending"`
		PGInvalidReceiptErrors  int      `json:"pg_invalid_receipt_errors"`
		PGVerifiedEventIDs      int      `json:"pg_verified_event_ids"`
		PGVerifiedDurableFields int      `json:"pg_verified_durable_receipt_fields"`
	} `json:"siem_delivery"`

	ReportSecretMatches int    `json:"report_secret_matches"`
	Verdict             string `json:"verdict"`
}

func main() {
	pkiDir := flag.String("pki-dir", "", "PKI directory")
	grpcAddr := flag.String("grpc-addr", "localhost:19091", "Kaname internal gRPC address")
	issuanceURL := flag.String("issuance-url", "https://localhost:19096", "Kaname issuance URL")
	jwksURL := flag.String("jwks-url", "https://localhost:19097", "Kaname JWKS/internal keyset URL")
	publicURL := flag.String("public-url", "https://localhost:19098", "Kaname public REST URL")
	internalURL := flag.String("internal-url", "https://localhost:19099", "Kaname internal REST URL")
	loginLaneURL := flag.String("login-lane-url", "https://localhost:19100", "Kaname Login Lane URL")
	sinkURL := flag.String("sink-url", "http://127.0.0.1:18080", "e2e-sink control URL")
	readerPort := flag.Uint("siem-reader-port", 18443, "localhost HTTPS port of the test SIEM reader")
	pgDSN := flag.String("pg-dsn", "", "PostgreSQL DSN for authoritative SIEM outbox verification (defaults to KANAME_E2E_PG_DSN)")
	kubeA := flag.String("kubeconfig-a", "", "kubeconfig for kind-a")
	kubeB := flag.String("kubeconfig-b", "", "kubeconfig for kind-b")
	gitSHA := flag.String("git-sha", "", "git HEAD SHA")
	kanameSHA := flag.String("kaname-sha256", "", "kaname binary SHA-256")
	migratorSHA := flag.String("migrator-sha256", "", "migrator binary SHA-256")
	kindVer := flag.String("kind-version", "", "kind version")
	reportDir := flag.String("report-dir", "", "output directory for JSON + Markdown proof")
	switchProfile := flag.String("switch-kaname-profile", "", "stand helper to restart Kaname in compatible-stop or serving mode")
	rotations := flag.Int("rotations", 2, "number of real kubelet projected token rotations to verify per cluster")
	rotationTimeout := flag.Duration("rotation-timeout", 25*time.Minute, "max wait for kubelet projected token rotations")
	flag.Parse()
	if *readerPort == 0 || *readerPort > 65535 {
		log.Fatal("invalid --siem-reader-port")
	}

	resolvedPGDSN := strings.TrimSpace(*pgDSN)
	if resolvedPGDSN == "" {
		resolvedPGDSN = strings.TrimSpace(os.Getenv("KANAME_E2E_PG_DSN"))
	}
	if *pkiDir == "" || *kubeA == "" || *kubeB == "" || *reportDir == "" || resolvedPGDSN == "" {
		log.Fatal("required flags: --pki-dir, --kubeconfig-a, --kubeconfig-b, --report-dir, and --pg-dsn (or KANAME_E2E_PG_DSN)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *rotationTimeout+10*time.Minute)
	defer cancel()

	report, err := runE2E(ctx, e2eConfig{
		pkiDir:          *pkiDir,
		grpcAddr:        *grpcAddr,
		issuanceURL:     *issuanceURL,
		jwksURL:         *jwksURL,
		publicURL:       *publicURL,
		internalURL:     *internalURL,
		loginLaneURL:    *loginLaneURL,
		sinkURL:         *sinkURL,
		readerPort:      *readerPort,
		pgDSN:           resolvedPGDSN,
		kubeA:           kubeCluster{Name: "kind-a", Kubeconfig: *kubeA},
		kubeB:           kubeCluster{Name: "kind-b", Kubeconfig: *kubeB},
		gitSHA:          *gitSHA,
		kanameSHA:       *kanameSHA,
		migratorSHA:     *migratorSHA,
		kindVersion:     *kindVer,
		reportDir:       *reportDir,
		switchProfile:   *switchProfile,
		rotations:       *rotations,
		rotationTimeout: *rotationTimeout,
	})
	if err != nil {
		log.Fatalf("E2E FAILED: %v", err)
	}
	log.Printf("E2E PASSED: verdict=%s duration=%ds commit_to_deny=%dms siem_events=%d pg_sent=%d pg_pending=%d",
		report.Verdict, report.DurationSeconds, report.TargetedRevocation.CommitToDenyMs,
		report.SIEMDelivery.UniqueEventsDelivered, report.SIEMDelivery.PGSIEMSent, report.SIEMDelivery.PGSIEMPending)
}

type e2eConfig struct {
	readerPort                                                                                   uint
	pkiDir, grpcAddr, issuanceURL, jwksURL, publicURL, internalURL, loginLaneURL, sinkURL, pgDSN string
	kubeA, kubeB                                                                                 kubeCluster
	gitSHA, kanameSHA, migratorSHA, kindVersion, reportDir                                       string
	switchProfile                                                                                string
	rotations                                                                                    int
	rotationTimeout                                                                              time.Duration
}

func runE2E(ctx context.Context, cfg e2eConfig) (e2eReport, error) {
	started := time.Now().UTC()
	rep := e2eReport{
		StartedAt:          started.Format(time.RFC3339),
		GitSHA:             cfg.gitSHA,
		KanameBinarySHA256: cfg.kanameSHA,
		MigratorBinSHA256:  cfg.migratorSHA,
		KindVersion:        cfg.kindVersion,
		Verdict:            "FAILED",
	}

	kc, err := newKanameClients(cfg.pkiDir, cfg.grpcAddr, cfg.issuanceURL, cfg.jwksURL, cfg.publicURL, cfg.internalURL, cfg.loginLaneURL, cfg.sinkURL)
	if err != nil {
		return rep, err
	}

	// Step 1: Inspect both kind clusters (identical OIDC issuer, disjoint signing keys).
	log.Printf("[step 1] Inspecting kind-a and kind-b OIDC discovery and JWKS...")
	if rep.KindAVersion, err = cfg.kubeA.serverVersion(ctx); err != nil {
		return rep, err
	}
	if rep.KindBVersion, err = cfg.kubeB.serverVersion(ctx); err != nil {
		return rep, err
	}
	issA, jwksA, thumbsA, err := cfg.kubeA.fetchOIDCAndJWKS(ctx)
	if err != nil {
		return rep, err
	}
	issB, jwksB, thumbsB, err := cfg.kubeB.fetchOIDCAndJWKS(ctx)
	if err != nil {
		return rep, err
	}
	rep.KindAOIDCIssuer = issA
	rep.KindBOIDCIssuer = issB
	rep.IdenticalIssuer = (issA == issB)
	rep.KindAKeyThumbprints = thumbsA
	rep.KindBKeyThumbprints = thumbsB
	if !rep.IdenticalIssuer {
		return rep, fmt.Errorf("expected identical OIDC issuers, got kind-a=%q kind-b=%q", issA, issB)
	}
	disjoint := true
	for _, ta := range thumbsA {
		if slices.Contains(thumbsB, ta) {
			disjoint = false
		}
	}
	rep.DisjointClusterKeys = disjoint
	if !disjoint {
		return rep, errors.New("kind-a and kind-b share a JWK thumbprint; clusters must have distinct signing keys")
	}
	log.Printf("  ok: identical iss=%s, kind-a=%s keys=%v, kind-b=%s keys=%v", issA, rep.KindAVersion, thumbsA, rep.KindBVersion, thumbsB)

	// Step 2: Bootstrap confidential interactive client and register two verified ACR2 Account Owners.
	log.Printf("[step 2] Bootstrapping interactive client and registering verified ACR2 owners A & B...")
	_, clientID, clientSecret, err := kc.bootstrapInteractiveClient(ctx, interactiveRedirectURI)
	if err != nil {
		return rep, err
	}
	ownerA, err := kc.registerVerifiedACR2Owner(ctx, "owner-a@r4-e2e.example", clientID, clientSecret, interactiveRedirectURI)
	if err != nil {
		return rep, fmt.Errorf("owner A ceremony: %w", err)
	}
	ownerB, err := kc.registerVerifiedACR2Owner(ctx, "owner-b@r4-e2e.example", clientID, clientSecret, interactiveRedirectURI)
	if err != nil {
		return rep, fmt.Errorf("owner B ceremony: %w", err)
	}
	rep.AccountAID = ownerA.AccountID
	rep.AccountBID = ownerB.AccountID
	log.Printf("  ok: ownerA account=%s, ownerB account=%s (both ACR2 verified)", ownerA.AccountID, ownerB.AccountID)

	// Step 3: Create Project A, SA A (Account A) and Project B, SA B (Account B) via real Kaname REST APIs.
	log.Printf("[step 3] Creating Projects, Service Accounts, and Custom Roles via Kaname REST API...")
	prjA, err := createProject(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-project-a", "initial-a")
	if err != nil {
		return rep, err
	}
	prjB, err := createProject(ctx, kc, ownerB.ACR2Token, ownerB.AccountID, "r4-project-b", "initial-b")
	if err != nil {
		return rep, err
	}
	saA, err := createServiceAccount(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4-sa-a")
	if err != nil {
		return rep, err
	}
	saB, err := createServiceAccount(ctx, kc, ownerB.ACR2Token, ownerB.AccountID, "r4-sa-b")
	if err != nil {
		return rep, err
	}
	rep.ProjectAID, rep.ProjectBID = prjA, prjB
	rep.ServiceAccountAID, rep.ServiceAccountBID = saA, saB

	roleAReader, err := createProjectRole(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4_prj_reader_a", []string{"get"})
	if err != nil {
		return rep, err
	}
	roleAUpdater, err := createProjectRole(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "r4_prj_updater_a", []string{"update"})
	if err != nil {
		return rep, err
	}
	roleBRW, err := createProjectRole(ctx, kc, ownerB.ACR2Token, ownerB.AccountID, "r4_prj_rw_b", []string{"get", "update"})
	if err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saA, roleAReader, "iam.project", prjA); err != nil {
		return rep, err
	}
	if _, err := createAccessBinding(ctx, kc, ownerB.ACR2Token, saB, roleBRW, "iam.project", prjB); err != nil {
		return rep, err
	}
	log.Printf("  ok: prjA=%s saA=%s (read-only), prjB=%s saB=%s (read+update)", prjA, saA, prjB, saB)

	// Step 4: Register WORKLOAD IdentityProviders kind-a (Account A) and kind-b (Account B) via NEW /iam/v1/identityProviders
	// + verify idempotency, conflict 409, purpose filtering, HUMAN_LOGIN step-up, cross-tenant refusal, and Account.Get/Update compat!
	log.Printf("[step 4] Registering WORKLOAD IdentityProviders kind-a & kind-b via /iam/v1/identityProviders (plus compat & isolation checks)...")
	issuerA, opIDA1, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "kind-a", issA, "kind-a-src", "idem-create-kind-a")
	if err != nil {
		return rep, fmt.Errorf("create IdentityProvider kind-a: %w", err)
	}
	rep.IdentityProviderContract.RegisteredViaNewAPI = true
	rep.IdentityProviderContract.PurposeWorkloadVerified = true
	// Idempotent replay with same key + same body -> MUST return exact same Operation ID!
	_, opIDA2, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, "kind-a", issA, "kind-a-src", "idem-create-kind-a")
	if err != nil {
		return rep, fmt.Errorf("idempotent replay kind-a: %w", err)
	}
	rep.IdempotencyReplaySameOp = (opIDA1 == opIDA2)
	if !rep.IdempotencyReplaySameOp {
		return rep, fmt.Errorf("idempotency replay returned different operation ids: %s vs %s", opIDA1, opIDA2)
	}
	// Conflicting body with same idempotency key -> MUST return 409 ALREADY_EXISTS!
	conflictCode, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/identityProviders", ownerA.ACR2Token, nil,
		buildCreateWorkloadIDPBody(ownerA.AccountID, "kind-a-mutated", issA, "kind-a-src", "idem-create-kind-a"), nil)
	if err != nil {
		return rep, err
	}
	rep.IdempotencyConflict409 = (conflictCode == http.StatusConflict)
	if !rep.IdempotencyConflict409 {
		return rep, fmt.Errorf("expected 409 on idempotency conflict, got %d", conflictCode)
	}

	issuerB, _, err := createWorkloadIdentityProvider(ctx, kc, ownerB.ACR2Token, ownerB.AccountID, "kind-b", issB, "kind-b-src", "idem-create-kind-b")
	if err != nil {
		return rep, fmt.Errorf("create IdentityProvider kind-b: %w", err)
	}
	rep.ProviderAID, rep.ProviderBID = issuerA.ProviderID, issuerB.ProviderID
	rep.AudienceA, rep.AudienceB = issuerA.AssertionAudience, issuerB.AssertionAudience
	rep.DistinctAudiences = (issuerA.ProviderID != issuerB.ProviderID && issuerA.AssertionAudience != issuerB.AssertionAudience)
	if !rep.DistinctAudiences {
		return rep, errors.New("expected distinct providerId and assertionAudience between Account A and Account B")
	}

	// Cross-tenant Account.Get(include_external_issuers=true) refusal.
	crossCode, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/accounts/"+ownerA.AccountID+"?includeExternalIssuers=true", ownerB.ACR2Token, nil, nil, nil)
	if err != nil {
		return rep, err
	}
	rep.CrossTenantIssuerReadDenied = (crossCode == http.StatusForbidden || crossCode == http.StatusNotFound)
	if !rep.CrossTenantIssuerReadDenied {
		return rep, fmt.Errorf("owner B reading Account A external issuers should be denied, got HTTP %d", crossCode)
	}
	if err := verifyAccountCompatAndHumanStepUp(ctx, kc, ownerA, ownerB, issuerA, issA, &rep.IdentityProviderContract); err != nil {
		return rep, fmt.Errorf("IdentityProvider / Account compat checks: %w", err)
	}
	log.Printf("  ok: providerA=%s audA=%s, providerB=%s audB=%s (new API + Account compat verified)", issuerA.ProviderID, issuerA.AssertionAudience, issuerB.ProviderID, issuerB.AssertionAudience)

	rep.IdentityProviderContract.CreateResultAndReplayMatched = true
	// Step 5: Prepare namespace, CA ConfigMap, and KSAs in both kind clusters to pin real KSA UIDs.
	log.Printf("[step 5] Preparing namespace r4, CA ConfigMap, and ServiceAccounts in kind-a and kind-b...")
	caPEMBytes, err := os.ReadFile(filepath.Join(cfg.pkiDir, "ca.crt")) // #nosec G304,G703 -- E2E-драйвер читает собственный CA стенда
	if err != nil {
		return rep, err
	}
	if err := cfg.kubeA.applyNamespaceAndCA(ctx, e2eNamespace, string(caPEMBytes)); err != nil {
		return rep, err
	}
	if err := cfg.kubeB.applyNamespaceAndCA(ctx, e2eNamespace, string(caPEMBytes)); err != nil {
		return rep, err
	}
	uidAProbe, err := cfg.kubeA.ensureServiceAccount(ctx, e2eNamespace, "probe")
	if err != nil {
		return rep, err
	}
	uidAControl, err := cfg.kubeA.ensureServiceAccount(ctx, e2eNamespace, "control")
	if err != nil {
		return rep, err
	}
	if _, err := cfg.kubeA.ensureServiceAccount(ctx, e2eNamespace, "unbound"); err != nil {
		return rep, err
	}
	uidARecreate, err := cfg.kubeA.ensureServiceAccount(ctx, e2eNamespace, "recreate-test")
	if err != nil {
		return rep, err
	}
	uidANameOnly, err := cfg.kubeA.ensureServiceAccount(ctx, e2eNamespace, "recreate-nameonly")
	if err != nil {
		return rep, err
	}
	uidBProbe, err := cfg.kubeB.ensureServiceAccount(ctx, e2eNamespace, "probe")
	if err != nil {
		return rep, err
	}
	rep.NegativeChecks.RecreatedOldUID = uidARecreate
	rep.IdentityProviderContract.NameOnlyOldUID = uidANameOnly

	// Step 6: Wave 4 readiness gate — SAKey.Issue BEFORE publishing JWKS MUST fail with FAILED_PRECONDITION!
	log.Printf("[step 6] Verifying Wave 4 policy readiness gate (SAKey.Issue BEFORE keyset publish -> FAILED_PRECONDITION)...")
	unreadyCode, unreadyErrCode, err := tryIssueProviderRefSAKey(ctx, kc, ownerA.ACR2Token, saA, issuerA, e2eNamespace, "probe", uidAProbe)
	if err != nil {
		return rep, err
	}
	// FAILED_PRECONDITION is HTTP 400 (gRPC code 9) either synchronously or inside Operation.error.code == 9.
	rep.UnreadySAKeyIssueRefused = (unreadyCode == http.StatusBadRequest || unreadyCode == http.StatusPreconditionFailed || unreadyErrCode == 9)
	if !rep.UnreadySAKeyIssueRefused {
		return rep, fmt.Errorf("expected FAILED_PRECONDITION before keyset publish, got http=%d opErr=%d", unreadyCode, unreadyErrCode)
	}
	log.Printf("  ok: unready policy refused SAKey.Issue (http=%d opErr=%d)", unreadyCode, unreadyErrCode)

	// Step 7: Publish real cluster JWKS via MANAGED_PUSH mTLS on :19097 and issue PROVIDER_REF SAKeys.
	log.Printf("[step 7] Publishing real kind-a and kind-b JWKS via MANAGED_PUSH mTLS and issuing SAKeys...")
	genA, err := publishManagedJWKS(ctx, kc, ownerA.AccountID, issuerA.ProviderID, issuerA.PolicyVersion, "kind-a-src", 0, jwksA)
	if err != nil {
		return rep, fmt.Errorf("publish kind-a JWKS: %w", err)
	}
	genB, err := publishManagedJWKS(ctx, kc, ownerB.AccountID, issuerB.ProviderID, issuerB.PolicyVersion, "kind-b-src", 0, jwksB)
	if err != nil {
		return rep, fmt.Errorf("publish kind-b JWKS: %w", err)
	}
	rep.ManagedPushGenA, rep.ManagedPushGenB = genA, genB
	if genA < 1 || genB < 1 {
		return rep, errors.New("expected active generations on both providers")
	}
	if err := verifyProviderPolicy(ctx, kc, ownerA, issuerA, genA); err != nil {
		return rep, err
	}
	if err := verifyProviderPolicy(ctx, kc, ownerB, issuerB, genB); err != nil {
		return rep, err
	}
	rep.IdentityProviderContract.PublishedPoliciesMatched = true
	if err := testIdentityProviderEndpoint(ctx, kc, ownerA.ACR2Token, issuerA.ProviderID); err != nil {
		return rep, fmt.Errorf("IdentityProvider.Test kind-a: %w", err)
	}
	if err := testIdentityProviderEndpoint(ctx, kc, ownerB.ACR2Token, issuerB.ProviderID); err != nil {
		return rep, fmt.Errorf("IdentityProvider.Test kind-b: %w", err)
	}
	rep.IdentityProviderContract.TestEndpointVerified = true

	keyAProbe, err := issueProviderRefSAKey(ctx, kc, ownerA.ACR2Token, saA, issuerA, e2eNamespace, "probe", uidAProbe)
	if err != nil {
		return rep, fmt.Errorf("issue key kind-a/probe: %w", err)
	}
	if _, err := issueProviderRefSAKey(ctx, kc, ownerA.ACR2Token, saA, issuerA, e2eNamespace, "control", uidAControl); err != nil {
		return rep, fmt.Errorf("issue key kind-a/control: %w", err)
	}
	if _, err := issueProviderRefSAKey(ctx, kc, ownerA.ACR2Token, saA, issuerA, e2eNamespace, "recreate-test", uidARecreate); err != nil {
		return rep, fmt.Errorf("issue key kind-a/recreate-test: %w", err)
	}
	if _, err := issueProviderRefSAKey(ctx, kc, ownerA.ACR2Token, saA, issuerA, e2eNamespace, "recreate-nameonly", ""); err != nil {
		return rep, fmt.Errorf("issue key kind-a/recreate-nameonly (name-only mode): %w", err)
	}
	if _, err := issueProviderRefSAKey(ctx, kc, ownerB.ACR2Token, saB, issuerB, e2eNamespace, "probe", uidBProbe); err != nil {
		return rep, fmt.Errorf("issue key kind-b/probe: %w", err)
	}

	// Verify active_bindings_count via Account.Get(include_external_issuers=true)
	rep.AccountGetActiveBindingsA, err = getIssuerActiveBindingsCount(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, issuerA.ProviderID)
	if err != nil {
		return rep, err
	}
	rep.AccountGetActiveBindingsB, err = getIssuerActiveBindingsCount(ctx, kc, ownerB.ACR2Token, ownerB.AccountID, issuerB.ProviderID)
	if err != nil {
		return rep, err
	}
	if rep.AccountGetActiveBindingsA != 4 || rep.AccountGetActiveBindingsB != 1 {
		return rep, fmt.Errorf("unexpected active_bindings_count: A=%d (want 4), B=%d (want 1)", rep.AccountGetActiveBindingsA, rep.AccountGetActiveBindingsB)
	}
	log.Printf("  ok: JWKS published (genA=%d genB=%d), SAKeys issued (activeBindings A=%d B=%d)", genA, genB, rep.AccountGetActiveBindingsA, rep.AccountGetActiveBindingsB)

	// Step 8: Deploy all Pods into BOTH kind-a and kind-b simultaneously so kubelet rotation timers start in parallel!
	log.Printf("[step 8] Deploying workload Pods into kind-a and kind-b (projected tokens only, expirationSeconds=%d)...", projectedTokenExpSeconds)
	if err := deployAllPodsParallel(ctx, cfg.kubeA, cfg.kubeB, issuerA.AssertionAudience, issuerB.AssertionAudience); err != nil {
		return rep, err
	}

	// Capture v1 projected token metadata & initial exchange in both clusters!
	metaAv1, exchAv1, err := exchangeAndAssertProjectGet(ctx, cfg.kubeA, "probe", saA, issuerA.ProviderID, prjA)
	if err != nil {
		return rep, fmt.Errorf("kind-a/probe v1 exchange: %w", err)
	}
	metaBv1, exchBv1, err := exchangeAndAssertProjectGet(ctx, cfg.kubeB, "probe", saB, issuerB.ProviderID, prjB)
	if err != nil {
		return rep, fmt.Errorf("kind-b/probe v1 exchange: %w", err)
	}
	rep.RotationsKindA = append(rep.RotationsKindA, rotationSample{
		Version: "v1", ObservedAt: time.Now().UTC().Format(time.RFC3339),
		TokenSHA256: metaAv1.SHA256Prefix, IAT: metaAv1.IAT, EXP: metaAv1.EXP,
		ExchangedJTI: exchAv1.JTI, ProjectGetOK: true,
	})
	rep.RotationsKindB = append(rep.RotationsKindB, rotationSample{
		Version: "v1", ObservedAt: time.Now().UTC().Format(time.RFC3339),
		TokenSHA256: metaBv1.SHA256Prefix, IAT: metaBv1.IAT, EXP: metaBv1.EXP,
		ExchangedJTI: exchBv1.JTI, ProjectGetOK: true,
	})
	log.Printf("  ok: v1 active — kind-a/probe sha=%s jti=%s; kind-b/probe sha=%s jti=%s", metaAv1.SHA256Prefix, exchAv1.JTI, metaBv1.SHA256Prefix, exchBv1.JTI)

	// Step 9: 4-row ProjectService.Get/Update matrix + independent owner control reads + matching InternalIAMService.Check!
	log.Printf("[step 9] Executing 4-row ProjectService.Get/Update matrix (Config 3: two accounts) + independent owner control reads + InternalIAMService.Check...")
	matrix, err := runProjectMatrix(ctx, kc, cfg.kubeA, cfg.kubeB, ownerA.ACR2Token, ownerB.ACR2Token, saA, saB, prjA, prjB)
	if err != nil {
		return rep, err
	}
	rep.ProjectMatrix = matrix
	log.Printf("  ok: all 4 ProjectService matrix rows, owner control reads, & 8 InternalIAMService.Check verdicts matched")

	// Step 9b: Config 1 (One Account + Shared SA + 2 links, identical iss & sub=r4:probe)
	// and Config 2 (One Account + 2 SAs with distinct roles on same Project, identical iss & sub=r4:probe)!
	log.Printf("[step 9b] Executing Config 1 (1 Account + Shared SA + 2 links) and Config 2 (1 Account + 2 SAs on same Project)...")
	c1Rep, err := runSharedSAConfig1(ctx, kc, ownerA, cfg.kubeA, cfg.kubeB, issA, issB, jwksA, jwksB, roleAReader, roleAUpdater, uidAProbe, uidBProbe)
	if err != nil {
		return rep, fmt.Errorf("config 1 (Shared SA): %w", err)
	}
	rep.Config1SharedSA = c1Rep
	c2Rep, err := runTwoSAsSameAccountConfig2(ctx, kc, ownerA, cfg.kubeA, cfg.kubeB, issA, issB, jwksA, jwksB, roleAReader, roleAUpdater, uidAProbe, uidBProbe)
	if err != nil {
		return rep, fmt.Errorf("config 2 (Two SAs same Account): %w", err)
	}
	rep.Config2TwoSAs = c2Rep

	// Step 10: Live permission flip on the EXACT SAME active token (no re-exchange!),
	// measuring bounded convergence for both InternalIAMService.Check and direct ProjectService.Update.
	log.Printf("[step 10] Executing live permission flip (DENY -> ALLOW -> DENY) on exact same active token %s (grant_timeout=%s, revoke_timeout=%s)...",
		exchAv1.JTI, roleFlipConvergenceTimeout, roleRevokeConvergenceTimeout)
	rep.LiveRoleFlip.SameActiveJTI = exchAv1.JTI
	rep.LiveRoleFlip.ConvergenceTimeoutMs = roleFlipConvergenceTimeout.Milliseconds()
	rep.LiveRoleFlip.RevokeTimeoutMs = roleRevokeConvergenceTimeout.Milliseconds()

	var readBefore probeProjectGetResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &readBefore); err != nil {
		return rep, err
	}
	if readBefore.HTTPStatus != http.StatusOK || readBefore.ActiveJTI != exchAv1.JTI {
		return rep, fmt.Errorf("role flip initial read failed: %+v", readBefore)
	}
	chkBefore, err := kc.internalCheck(ctx, "service_account:"+saA, "v_update", "project:"+prjA)
	if err != nil {
		return rep, fmt.Errorf("role flip Check before grant: %w", err)
	}
	rep.LiveRoleFlip.BeforeGrantCheckAllowed = chkBefore
	var updBefore probeProjectUpdateResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-update",
		map[string]any{"project_id": prjA, "description": "must-fail-before-grant"}, &updBefore); err != nil {
		return rep, err
	}
	rep.LiveRoleFlip.BeforeGrantStatus = updBefore.HTTPStatus
	if chkBefore || updBefore.HTTPStatus != http.StatusForbidden || updBefore.ActiveJTI != exchAv1.JTI {
		return rep, fmt.Errorf("role flip before grant: check=%v status=%d jti=%s (want false / 403 / %s)",
			chkBefore, updBefore.HTTPStatus, updBefore.ActiveJTI, exchAv1.JTI)
	}
	var readAfterRefusalBefore probeProjectGetResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &readAfterRefusalBefore); err != nil {
		return rep, err
	}
	rep.LiveRoleFlip.BeforeGrantDescUnchanged = (readAfterRefusalBefore.HTTPStatus == http.StatusOK && readAfterRefusalBefore.Description == readBefore.Description)
	if !rep.LiveRoleFlip.BeforeGrantDescUnchanged {
		return rep, fmt.Errorf("role flip before-grant refusal mutated project description: got %q want %q",
			readAfterRefusalBefore.Description, readBefore.Description)
	}

	tempBindingID, err := createAccessBinding(ctx, kc, ownerA.ACR2Token, saA, roleAUpdater, "iam.project", prjA)
	if err != nil {
		return rep, fmt.Errorf("grant temporary updater role: %w", err)
	}
	grantRes, err := waitForRoleFlipConvergence(
		ctx,
		roleFlipConvergenceTimeout,
		roleFlipPollInterval,
		true,
		exchAv1.JTI,
		func(callCtx context.Context) (bool, error) {
			return kc.internalCheck(callCtx, "service_account:"+saA, "v_update", "project:"+prjA)
		},
		func(callCtx context.Context) (probeProjectUpdateResp, error) {
			var resp probeProjectUpdateResp
			err := cfg.kubeA.probeCall(callCtx, e2eNamespace, "probe", http.MethodPost, "/project-update",
				map[string]any{"project_id": prjA, "description": "flipped-live-with-same-token"}, &resp)
			return resp, err
		},
	)
	if err != nil {
		rep.LiveRoleFlip.GrantObservations = grantRes.Observations
		return rep, fmt.Errorf("role flip after grant did not converge: %w", err)
	}
	rep.LiveRoleFlip.GrantConvergenceMs = grantRes.ElapsedMs
	rep.LiveRoleFlip.GrantAttempts = grantRes.Attempts
	rep.LiveRoleFlip.GrantObservations = grantRes.Observations
	rep.LiveRoleFlip.AfterGrantCheckAllowed = grantRes.CheckAllowed
	rep.LiveRoleFlip.AfterGrantStatus = grantRes.UpdateResp.HTTPStatus

	var readAfter probeProjectGetResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &readAfter); err != nil {
		return rep, err
	}
	rep.LiveRoleFlip.AfterGrantDescRead = readAfter.Description
	if readAfter.HTTPStatus != http.StatusOK || readAfter.ActiveJTI != exchAv1.JTI || readAfter.Description != "flipped-live-with-same-token" {
		return rep, fmt.Errorf("role flip readback mismatch: %+v", readAfter)
	}

	if err := deleteAccessBinding(ctx, kc, ownerA.ACR2Token, tempBindingID); err != nil {
		return rep, fmt.Errorf("delete temporary updater role: %w", err)
	}
	revokeRes, err := waitForRoleFlipConvergence(
		ctx,
		roleRevokeConvergenceTimeout,
		roleFlipPollInterval,
		false,
		exchAv1.JTI,
		func(callCtx context.Context) (bool, error) {
			return kc.internalCheck(callCtx, "service_account:"+saA, "v_update", "project:"+prjA)
		},
		func(callCtx context.Context) (probeProjectUpdateResp, error) {
			var resp probeProjectUpdateResp
			err := cfg.kubeA.probeCall(callCtx, e2eNamespace, "probe", http.MethodPost, "/project-update",
				map[string]any{"project_id": prjA, "description": "must-fail-after-delete"}, &resp)
			return resp, err
		},
	)
	if err != nil {
		rep.LiveRoleFlip.RevokeObservations = revokeRes.Observations
		return rep, fmt.Errorf("role flip after delete did not converge within %s: %w", roleRevokeConvergenceTimeout, err)
	}
	rep.LiveRoleFlip.RevokeConvergenceMs = revokeRes.ElapsedMs
	rep.LiveRoleFlip.RevokeCheckDeniedMs = revokeRes.CheckDeniedElapsedMs
	rep.LiveRoleFlip.RevokeDirectUpdateDeniedMs = revokeRes.DirectUpdateDeniedElapsedMs
	rep.LiveRoleFlip.RevokeAttempts = revokeRes.Attempts
	rep.LiveRoleFlip.RevokeObservations = revokeRes.Observations
	rep.LiveRoleFlip.AfterDeleteCheckAllowed = revokeRes.CheckAllowed
	rep.LiveRoleFlip.AfterDeleteStatus = revokeRes.UpdateResp.HTTPStatus

	// Explicit post-sustained-denial control check: issue a direct Update with a distinct marker
	// and confirm with an independent read that the denied Update did not mutate the project.
	var readBeforePostDeny probeProjectGetResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &readBeforePostDeny); err != nil {
		return rep, err
	}
	var postDenyUpd probeProjectUpdateResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-update",
		map[string]any{"project_id": prjA, "description": "must-fail-after-sustained-deny"}, &postDenyUpd); err != nil {
		return rep, err
	}
	if postDenyUpd.HTTPStatus != http.StatusForbidden || postDenyUpd.ActiveJTI != exchAv1.JTI {
		return rep, fmt.Errorf("post-sustained-denial Update expected 403 on same JTI, got %+v", postDenyUpd)
	}
	var readStillOK probeProjectGetResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &readStillOK); err != nil {
		return rep, err
	}
	rep.LiveRoleFlip.ReadStillAllowed = (readStillOK.HTTPStatus == http.StatusOK && readStillOK.ActiveJTI == exchAv1.JTI)
	rep.LiveRoleFlip.AfterDeleteDescUnchanged = (readStillOK.Description == readBeforePostDeny.Description && readStillOK.Description != "must-fail-after-sustained-deny")
	var kindBStillOK probeProjectGetResp
	if err := cfg.kubeB.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjB}, &kindBStillOK); err != nil {
		return rep, err
	}
	rep.LiveRoleFlip.KindBUnaffected = (kindBStillOK.HTTPStatus == http.StatusOK)
	if !rep.LiveRoleFlip.ReadStillAllowed || !rep.LiveRoleFlip.AfterDeleteDescUnchanged || !rep.LiveRoleFlip.KindBUnaffected {
		return rep, fmt.Errorf("role flip post-delete controls failed: readStillAllowed=%v desc=%q kindB=%v",
			rep.LiveRoleFlip.ReadStillAllowed, readStillOK.Description, rep.LiveRoleFlip.KindBUnaffected)
	}
	log.Printf("  ok: live role flip 403 -> 200 (converged in %dms, %d attempt(s), readback verified) -> sustained 403 (check=%dms direct_update=%dms sustained=%dms, %d attempt(s)) on identical active JTI %s",
		grantRes.ElapsedMs, grantRes.Attempts, revokeRes.CheckDeniedElapsedMs, revokeRes.DirectUpdateDeniedElapsedMs, revokeRes.ElapsedMs, revokeRes.Attempts, exchAv1.JTI)

	// Step 11: Negative, isolation, transport, replay-retry, recreated-KSA, and Pod-restart checks!
	log.Printf("[step 11] Running cross-cluster, unbound KSA, TLS/redirect, replay-retry, recreated-KSA, and Pod-restart checks...")
	if err := runNegativeAndResilienceChecks(ctx, kc, cfg.kubeA, cfg.kubeB, issuerA.AssertionAudience, saA, prjA, exchAv1.JTI, &rep); err != nil {
		return rep, err
	}
	log.Printf("  ok: all negative, isolation, recreated-KSA (oldUID=%s newUID=%s), and Pod-restart checks passed",
		rep.NegativeChecks.RecreatedOldUID, rep.NegativeChecks.RecreatedNewUID)

	// Step 12: Wait for N real kubelet projected token rotations (v1 -> v2 -> v3) in BOTH kind-a AND kind-b in parallel!
	log.Printf("[step 12] Waiting for %d real kubelet projected token rotation(s) in BOTH kind-a and kind-b in parallel (timeout=%s)...",
		cfg.rotations, cfg.rotationTimeout)
	rotCtx, rotCancel := context.WithTimeout(ctx, cfg.rotationTimeout)
	defer rotCancel()
	if err := waitForRotationsParallel(rotCtx, cfg.kubeA, cfg.kubeB, saA, saB, issuerA.ProviderID, issuerB.ProviderID, prjA, prjB, cfg.rotations, &rep); err != nil {
		return rep, err
	}
	log.Printf("  ok: both clusters completed %d genuine kubelet token rotation(s)", cfg.rotations)

	// Step 13: Stop new federation traffic and revoke one existing binding.
	log.Printf("[step 13] Exercising targeted revoke for the kind-a/probe binding (%s)...", keyAProbe)
	// Refresh ownerA ACR2 session if close to the 15-minute SelfServiceFreshness window
	// after waiting for two real kubelet projected-token rotations.
	if time.Since(ownerA.IssuedAt) > 8*time.Minute {
		log.Printf("  refreshing ownerA ACR2 session before final targeted revoke (age=%s)...", time.Since(ownerA.IssuedAt).Round(time.Second))
		if err := kc.refreshOwnerACR2(ctx, &ownerA, clientID, clientSecret, interactiveRedirectURI); err != nil {
			return rep, fmt.Errorf("refresh ownerA ACR2 session: %w", err)
		}
	}

	// Ensure kind-a/probe holds a freshly exchanged active token well before its exp,
	// record its pre-revoke projected JWT metadata (iat, sha256 prefix), and snapshot
	// the pre-revoke projected JWT in Pod RAM so we verify BOTH old and genuinely fresh
	// post-revoke projected JWTs (from a brand-new Pod with iat >= tRevokeCommit) fail!
	var preRevokeMeta probeTokenMeta
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodGet, "/token-meta", nil, &preRevokeMeta); err != nil {
		return rep, fmt.Errorf("read pre-revoke token-meta kind-a/probe: %w", err)
	}
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/snapshot-projected", nil, nil); err != nil {
		return rep, fmt.Errorf("snapshot projected JWT kind-a/probe: %w", err)
	}
	_, preRevokeExch, err := exchangeAndAssertProjectGet(ctx, cfg.kubeA, "probe", saA, issuerA.ProviderID, prjA)
	if err != nil {
		return rep, fmt.Errorf("pre-revoke exchange kind-a/probe: %w", err)
	}
	var stopPool *pgxpool.Pool
	var controlToken probeExchangeResp
	if cfg.switchProfile != "" {
		_, controlToken, err = exchangeAndAssertProjectGet(ctx, cfg.kubeB, "probe", saB, issuerB.ProviderID, prjB)
		if err != nil {
			return rep, fmt.Errorf("prepare independent token before stop: %w", err)
		}
		stopPool, err = pgxpool.New(ctx, cfg.pgDSN)
		if err != nil {
			return rep, err
		}
		defer stopPool.Close()
		version, err := readMigrationVersion(ctx, stopPool)
		if err != nil {
			return rep, fmt.Errorf("read schema revision before stop: %w", err)
		}
		stop := &compatibilityStopReport{BinarySHA256: cfg.kanameSHA, SchemaVersion: version}
		rep.CompatibilityStop = stop
		if err := switchKanameProfile(ctx, kc, cfg.switchProfile, "compatible-stop"); err != nil {
			return rep, err
		}
		if current, err := readMigrationVersion(ctx, stopPool); err != nil || current != version {
			return rep, fmt.Errorf("schema changed in stopped mode: got %d, want %d (err=%v)", current, version, err)
		}
		if err := verifyProviderPolicy(ctx, kc, ownerA, issuerA, genA); err != nil {
			return rep, fmt.Errorf("read existing provider through both APIs in stopped mode: %w", err)
		}
		if err := verifyStoppedRegistrations(ctx, kc, stopPool, ownerA, issA, stop); err != nil {
			return rep, fmt.Errorf("registration stop: %w", err)
		}
		if stop.KindAGrantStatus, err = verifyStoppedGrant(ctx, cfg.kubeA); err != nil {
			return rep, err
		}
		if stop.KindBGrantStatus, err = verifyStoppedGrant(ctx, cfg.kubeB); err != nil {
			return rep, err
		}
	}
	var auditUse, auditDenial probeProjectGetResp
	if auditUse, err = checkCompatibilityProjectGet(ctx, cfg.kubeA, prjA, preRevokeExch, true); err != nil {
		return rep, err
	}
	usedAt := time.Now().UTC()
	if stop := rep.CompatibilityStop; stop != nil {
		stop.KindATokenInStoppedMode = auditUse.HTTPStatus
	}
	rep.TargetedRevocation.RevokedKeyID = keyAProbe
	rep.TargetedRevocation.ActiveJTIBeforeRevoke = preRevokeExch.JTI
	rep.TargetedRevocation.PreRevokeProjectedSHA256 = preRevokeMeta.SHA256Prefix
	rep.TargetedRevocation.PreRevokeProjectedIAT = preRevokeMeta.IAT

	failCode, _, err := kc.doJSON(ctx, kc.sinkHTTP, http.MethodPost, kc.sinkURL+"/siem/fail-next?n=1", "", nil, nil, nil)
	if err != nil || failCode != http.StatusOK {
		return rep, fmt.Errorf("arm SIEM failure failed: code=%d err=%v", failCode, err)
	}
	// Perform real SAKey.Revoke via Owner A ACR2!
	var revokeOp apiOperation
	revCode, revRaw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodDelete,
		kc.publicURL+"/iam/v1/serviceAccounts/"+saA+"/keys/"+keyAProbe, ownerA.ACR2Token, nil, nil, &revokeOp)
	if err != nil || revCode != http.StatusOK {
		return rep, fmt.Errorf("SAKey.Revoke HTTP %d: %s (err=%v)", revCode, truncateMsg(revRaw), err)
	}
	if _, err := kc.awaitOp(ctx, ownerA.ACR2Token, revokeOp); err != nil {
		return rep, fmt.Errorf("SAKey.Revoke op failed: %w", err)
	}
	tRevokeCommit := time.Now().UTC()
	rep.TargetedRevocation.RevokeCommittedAt = tRevokeCommit.Format(time.RFC3339Nano)

	// Measure commit-to-denial latency on the EXACT SAME active token (well before exp!).
	var deniedStatus int
	var tDenied time.Time
	denyDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(denyDeadline) {
		var getResp probeProjectGetResp
		if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": prjA}, &getResp); err != nil {
			return rep, err
		}
		if getResp.HTTPStatus == http.StatusUnauthorized || getResp.HTTPStatus == http.StatusForbidden {
			tDenied = time.Now().UTC()
			auditDenial = getResp
			deniedStatus = getResp.HTTPStatus
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if tDenied.IsZero() {
		return rep, errors.New("revoked active token was NOT denied within 10s of SAKey.Revoke")
	}
	latencyMs := tDenied.Sub(tRevokeCommit).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	rep.TargetedRevocation.DeniedAt = tDenied.Format(time.RFC3339Nano)
	rep.TargetedRevocation.CommitToDenyMs = latencyMs
	rep.TargetedRevocation.ActiveTokenHTTPStatus = deniedStatus
	if latencyMs > 5000 {
		return rep, fmt.Errorf("revocation commit-to-denial latency %dms exceeded 5000ms SLA", latencyMs)
	}

	if stop := rep.CompatibilityStop; stop != nil {
		independent, err := checkCompatibilityProjectGet(ctx, cfg.kubeB, prjB, controlToken, true)
		if err != nil {
			return rep, err
		}
		stop.KindBTokenAfterRevoke = independent.HTTPStatus
		if err := readStoppedRevocation(ctx, stopPool, ownerA.AccountID, keyAProbe, stop); err != nil {
			return rep, fmt.Errorf("read committed revoke audit and invalidation in stopped mode: %w", err)
		}
		if err := switchKanameProfile(ctx, kc, cfg.switchProfile, "serving"); err != nil {
			return rep, err
		}
		current, err := readMigrationVersion(ctx, stopPool)
		if err != nil || current != stop.SchemaVersion {
			return rep, fmt.Errorf("schema changed on return to serving: got %d, want %d (err=%v)", current, stop.SchemaVersion, err)
		}
		stop.SameSchemaAfterReturn = true
		revoked, err := checkCompatibilityProjectGet(ctx, cfg.kubeA, prjA, preRevokeExch, false)
		if err != nil {
			return rep, err
		}
		stop.KindATokenAfterReturn = revoked.HTTPStatus
		independent, err = checkCompatibilityProjectGet(ctx, cfg.kubeB, prjB, controlToken, true)
		if err != nil {
			return rep, err
		}
		stop.KindBTokenAfterReturn = independent.HTTPStatus
		if _, _, err := createWorkloadIdentityProvider(ctx, kc, ownerA.ACR2Token, ownerA.AccountID, stoppedProviderName, issA, stoppedProviderName, stoppedProviderName); err != nil {
			return rep, fmt.Errorf("retry the stopped registration after reopening: %w", err)
		}
		stop.RegistrationResumed = true
	}

	// 1) Old (pre-revoke snapshotted) projected JWT from kind-a/probe MUST fail!
	var revokedOldExch probeExchangeResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/exchange-snapshot", nil, &revokedOldExch); err != nil {
		return rep, err
	}
	rep.IdentityProviderContract.RevokedOldProjectedDenied = (revokedOldExch.HTTPStatus == http.StatusBadRequest || revokedOldExch.HTTPStatus == http.StatusUnauthorized)
	if !rep.IdentityProviderContract.RevokedOldProjectedDenied {
		return rep, fmt.Errorf("expected revoked binding OLD projected JWT denial, got HTTP %d", revokedOldExch.HTTPStatus)
	}

	// 2) Brand-new Pod using the same revoked KSA receives a genuinely FRESH projected JWT
	// minted AFTER tRevokeCommit (fresh.iat >= tRevokeCommit.Unix(), distinct SHA-256) and MUST fail!
	if sleepLeft := time.Until(tRevokeCommit.Add(1100 * time.Millisecond)); sleepLeft > 0 {
		time.Sleep(sleepLeft)
	}
	const postRevokePodName = "probe-post-revoke"
	if err := cfg.kubeA.deployProbePod(ctx, e2eNamespace, postRevokePodName, "probe", issuerA.AssertionAudience, projectedTokenExpSeconds); err != nil {
		return rep, fmt.Errorf("deploy fresh post-revoke pod: %w", err)
	}
	defer func() {
		_, _ = cfg.kubeA.kubectl(context.Background(), "", "-n", e2eNamespace, "delete", "pod", postRevokePodName, "--force", "--grace-period=0")
	}()
	var freshMeta probeTokenMeta
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, postRevokePodName, http.MethodGet, "/token-meta", nil, &freshMeta); err != nil {
		return rep, fmt.Errorf("read fresh post-revoke token-meta: %w", err)
	}
	if freshMeta.SHA256Prefix == "" || freshMeta.SHA256Prefix == preRevokeMeta.SHA256Prefix {
		return rep, fmt.Errorf("post-revoke pod did not receive a distinct fresh projected JWT (pre=%s fresh=%s)",
			preRevokeMeta.SHA256Prefix, freshMeta.SHA256Prefix)
	}
	if freshMeta.IAT < tRevokeCommit.Unix() {
		return rep, fmt.Errorf("post-revoke pod projected JWT iat=%d is older than revoke commit %d",
			freshMeta.IAT, tRevokeCommit.Unix())
	}
	rep.TargetedRevocation.PostRevokeFreshProjectedSHA256 = freshMeta.SHA256Prefix
	rep.TargetedRevocation.PostRevokeFreshProjectedIAT = freshMeta.IAT

	var revokedExch probeExchangeResp
	if err := cfg.kubeA.probeCall(ctx, e2eNamespace, postRevokePodName, http.MethodPost, "/exchange", map[string]any{"store": false}, &revokedExch); err != nil {
		return rep, err
	}
	rep.TargetedRevocation.FreshExchangeDenied = (revokedExch.HTTPStatus == http.StatusBadRequest || revokedExch.HTTPStatus == http.StatusUnauthorized)
	rep.IdentityProviderContract.RevokedFreshProjectedDenied = rep.TargetedRevocation.FreshExchangeDenied
	if !rep.TargetedRevocation.FreshExchangeDenied {
		return rep, fmt.Errorf("expected revoked binding fresh post-revoke JWT exchange denial, got HTTP %d", revokedExch.HTTPStatus)
	}

	// Positive controls: sibling binding on SAME SA A (kind-a/control) AND kind-b/probe MUST STILL SUCCEED!
	if _, _, err := exchangeAndAssertProjectGet(ctx, cfg.kubeA, "control", saA, issuerA.ProviderID, prjA); err != nil {
		return rep, fmt.Errorf("positive control kind-a/control failed after targeted revoke: %w", err)
	}
	rep.TargetedRevocation.ControlSiblingAllowed = true
	if _, _, err := exchangeAndAssertProjectGet(ctx, cfg.kubeB, "probe", saB, issuerB.ProviderID, prjB); err != nil {
		return rep, fmt.Errorf("positive control kind-b/probe failed after targeted revoke: %w", err)
	}
	rep.TargetedRevocation.KindBProbeAllowed = true
	log.Printf("  ok: targeted revoke denied active token in %dms (HTTP %d); sibling kind-a/control & kind-b/probe unaffected", latencyMs, deniedStatus)

	// Step 14: Verify live E05 SIEM delivery (including 503 retry recovery, authoritative PG outbox confirmation, and zero secrets)!
	log.Printf("[step 14] Verifying live E05 SIEM delivery, PostgreSQL persisted receipts, retry recovery, tenant separation, and zero secrets...")
	if err := verifySIEMDelivery(ctx, kc, cfg.pgDSN, ownerA.AccountID, ownerB.AccountID, &rep); err != nil {
		return rep, err
	}
	rep.TargetedAuditChain, err = verifyTargetedAuditChain(ctx, cfg.pgDSN, targetedAuditObservation{
		AccountID: ownerA.AccountID, ActorID: ownerA.UserID, CredentialID: keyAProbe,
		ProjectID: prjA, RevokeOperationID: revokeOp.ID, Exchange: preRevokeExch,
		Use: auditUse, Denial: auditDenial, UsedAt: usedAt, RevokedAt: tRevokeCommit, DeniedAt: tDenied,
	})
	if err != nil {
		return rep, fmt.Errorf("targeted audit chain: %w", err)
	}
	if err := verifyTargetedAuditReaders(ctx, kc, cfg.readerPort, ownerB.AccountID, &rep.TargetedAuditChain); err != nil {
		return rep, fmt.Errorf("SIEM reader isolation: %w", err)
	}
	if stop := rep.CompatibilityStop; stop != nil {
		if rep.TargetedAuditChain.RevokeEventID != stop.RevokeAuditEventID || rep.TargetedAuditChain.InvalidationEventID != stop.RevokeInvalidationEventID {
			return rep, errors.New("reopening changed the stopped-mode revocation audit or invalidation ID")
		}
		stop.RevokeAuditRetainedDelivered = true
	}

	completed := time.Now().UTC()
	rep.CompletedAt = completed.Format(time.RFC3339)
	rep.DurationSeconds = int64(completed.Sub(started).Seconds())
	rep.Verdict = "PASS"

	// Write sanitized JSON & Markdown proof and run final secret scan on both!
	if err := writeAndScanReports(cfg.reportDir, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

type issuerCreatedInfo struct {
	ProviderID        string
	AssertionAudience string
	PolicyVersion     int64
	PolicyDigest      string
	ETag              string
}

func buildCreateIssuerBody(name, issuer, sourceRef, idemKey string) map[string]any {
	return map[string]any{
		"updateMask": "externalIssuerChange",
		"externalIssuerChange": map[string]any{
			"idempotencyKey": idemKey,
			"create": map[string]any{
				"name":      name,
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
		},
	}
}

func createManagedPushIssuer(ctx context.Context, kc *kanameClients, bearer, accountID, name, issuer, sourceRef, idemKey string) (issuerCreatedInfo, string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPatch, kc.publicURL+"/iam/v1/accounts/"+accountID, bearer, nil,
		buildCreateIssuerBody(name, issuer, sourceRef, idemKey), &op)
	if err != nil {
		return issuerCreatedInfo{}, "", err
	}
	if code != http.StatusOK {
		return issuerCreatedInfo{}, "", fmt.Errorf("Account.Update create issuer HTTP %d: %s", code, truncateMsg(raw))
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return issuerCreatedInfo{}, "", err
	}

	// Read committed issuer state via Account.Get(includeExternalIssuers=true).
	var acctDoc struct {
		ExternalIssuers struct {
			Items []struct {
				ID                string `json:"id"`
				Name              string `json:"name"`
				AssertionAudience string `json:"assertionAudience"`
				ETag              string `json:"etag"`
				Policies          []struct {
					Version json.Number `json:"version"`
					Digest  string      `json:"digest"`
				} `json:"policies"`
			} `json:"items"`
		} `json:"externalIssuers"`
	}
	gCode, gRaw, gErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/accounts/"+accountID+"?includeExternalIssuers=true&externalIssuersPageSize=50",
		bearer, nil, nil, &acctDoc)
	if gErr != nil || gCode != http.StatusOK {
		return issuerCreatedInfo{}, op.ID, fmt.Errorf("Account.Get after create issuer HTTP %d: %s (err=%v)", gCode, truncateMsg(gRaw), gErr)
	}
	for _, it := range acctDoc.ExternalIssuers.Items {
		if it.Name == name && len(it.Policies) > 0 {
			pv, _ := it.Policies[0].Version.Int64()
			info := issuerCreatedInfo{
				ProviderID:        it.ID,
				AssertionAudience: it.AssertionAudience,
				PolicyVersion:     pv,
				PolicyDigest:      it.Policies[0].Digest,
				ETag:              it.ETag,
			}
			if err := verifyAccountResult(op.Response, accountID, info); err != nil {
				return info, op.ID, err
			}
			return info, op.ID, nil
		}
	}
	return issuerCreatedInfo{}, op.ID, fmt.Errorf("created issuer %q not found in Account.Get externalIssuers", name)
}

func publishManagedJWKS(ctx context.Context, kc *kanameClients, accountID, providerID string, policyVersion int64, sourceRef string, expectedGen int64, jwksRaw []byte) (int64, error) {
	var out struct {
		Generation int64 `json:"generation"`
		KeyCount   int   `json:"key_count"`
	}
	code, raw, err := kc.doJSON(ctx, kc.serviceHTTP, http.MethodPost, kc.jwksURL+"/internal/workload-federation/keysets/publish", "", nil, map[string]any{
		"account_id":          accountID,
		"provider_id":         providerID,
		"policy_version":      policyVersion,
		"source_ref":          sourceRef,
		"expected_generation": expectedGen,
		"jwks":                json.RawMessage(jwksRaw),
	}, &out)
	if err != nil {
		return 0, err
	}
	if code != http.StatusOK || out.Generation < 1 || out.KeyCount < 1 {
		return 0, fmt.Errorf("MANAGED_PUSH publish HTTP %d: %s", code, truncateMsg(raw))
	}
	return out.Generation, nil
}

type saKeyK8sConstraintDoc struct {
	Namespace          string `json:"namespace"`
	ServiceAccountName string `json:"serviceAccountName"`
	ServiceAccountUID  string `json:"serviceAccountUid"`
}

type saKeyFederatedRefDoc struct {
	ProviderID    string                `json:"providerId"`
	PolicyVersion int64                 `json:"policyVersion"`
	PolicyDigest  string                `json:"policyDigest"`
	Subject       string                `json:"subject"`
	Kubernetes    saKeyK8sConstraintDoc `json:"kubernetes"`
}

type saKeyProviderRefBody struct {
	Name               string               `json:"name"`
	Description        string               `json:"description"`
	Kind               string               `json:"credentialKind"`
	Audience           []string             `json:"audience"`
	FederatedReference saKeyFederatedRefDoc `json:"federatedReference"`
}

func buildSAKeyProviderRefBody(issuer issuerCreatedInfo, ns, ksaName, ksaUID string) saKeyProviderRefBody {
	return saKeyProviderRefBody{
		Name:        fmt.Sprintf("fed-%s-%s", ns, ksaName),
		Description: "R4 two-kind E2E binding",
		Kind:        iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED.String(),
		Audience:    []string{kanameAudience},
		FederatedReference: saKeyFederatedRefDoc{
			ProviderID:    issuer.ProviderID,
			PolicyVersion: issuer.PolicyVersion,
			PolicyDigest:  issuer.PolicyDigest,
			Subject:       fmt.Sprintf("system:serviceaccount:%s:%s", ns, ksaName),
			Kubernetes: saKeyK8sConstraintDoc{
				Namespace:          ns,
				ServiceAccountName: ksaName,
				ServiceAccountUID:  ksaUID,
			},
		},
	}
}

func tryIssueProviderRefSAKey(ctx context.Context, kc *kanameClients, bearer, saID string, issuer issuerCreatedInfo, ns, ksaName, ksaUID string) (httpStatus int, opErrCode int, err error) {
	var op apiOperation
	code, _, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/serviceAccounts/"+saID+"/keys", bearer, nil,
		buildSAKeyProviderRefBody(issuer, ns, ksaName, ksaUID), &op)
	if err != nil {
		return 0, 0, err
	}
	if code == http.StatusOK && op.ID != "" {
		deadline := time.Now().Add(30 * time.Second)
		for !op.Done && time.Now().Before(deadline) {
			time.Sleep(150 * time.Millisecond)
			var next apiOperation
			pCode, _, pErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet, kc.publicURL+"/operations/"+url.PathEscape(op.ID), bearer, nil, nil, &next)
			if pErr != nil {
				return code, 0, pErr
			}
			if pCode != http.StatusOK {
				return pCode, 0, nil
			}
			op = next
		}
		if op.Error != nil {
			return code, op.Error.Code, nil
		}
	}
	return code, 0, nil
}

func issueProviderRefSAKey(ctx context.Context, kc *kanameClients, bearer, saID string, issuer issuerCreatedInfo, ns, ksaName, ksaUID string) (string, error) {
	return issueProviderRefSAKeyNamed(ctx, kc, bearer, saID, fmt.Sprintf("fed-%s-%s", ns, ksaName), issuer, ns, ksaName, ksaUID)
}

func getIssuerActiveBindingsCount(ctx context.Context, kc *kanameClients, bearer, accountID, providerID string) (int64, error) {
	var doc struct {
		ExternalIssuers struct {
			Items []struct {
				ID                  string      `json:"id"`
				ActiveBindingsCount json.Number `json:"activeBindingsCount"`
			} `json:"items"`
		} `json:"externalIssuers"`
	}
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/accounts/"+accountID+"?includeExternalIssuers=true&externalIssuerProviderId="+url.QueryEscape(providerID),
		bearer, nil, nil, &doc)
	if err != nil {
		return 0, err
	}
	if code != http.StatusOK || len(doc.ExternalIssuers.Items) != 1 {
		return 0, fmt.Errorf("Account.Get external issuers HTTP %d len=%d raw=%s", code, len(doc.ExternalIssuers.Items), truncateMsg(raw))
	}
	n, _ := doc.ExternalIssuers.Items[0].ActiveBindingsCount.Int64()
	return n, nil
}

func createProject(ctx context.Context, kc *kanameClients, bearer, accountID, name, desc string) (string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/projects", bearer, nil, map[string]any{
		"accountId": accountID, "name": name, "description": desc,
	}, &op)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("Project.Create HTTP %d: %s (err=%v)", code, truncateMsg(raw), err)
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return "", err
	}
	var resp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(op.Response, &resp)
	if resp.ID != "" {
		return resp.ID, nil
	}
	var listDoc struct {
		Projects []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"projects"`
	}
	lCode, lRaw, lErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/projects?accountId="+url.QueryEscape(accountID)+"&pageSize=1000", bearer, nil, nil, &listDoc)
	if lErr != nil || lCode != http.StatusOK {
		return "", fmt.Errorf("Project.List after create HTTP %d: %s (err=%v)", lCode, truncateMsg(lRaw), lErr)
	}
	for _, p := range listDoc.Projects {
		if p.Name == name {
			return p.ID, nil
		}
	}
	return "", fmt.Errorf("Project.Create %s succeeded but project not found in List", name)
}

func createServiceAccount(ctx context.Context, kc *kanameClients, bearer, accountID, name string) (string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/serviceAccounts", bearer, nil, map[string]any{
		"accountId": accountID, "name": name,
	}, &op)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("ServiceAccount.Create HTTP %d: %s (err=%v)", code, truncateMsg(raw), err)
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return "", err
	}
	var resp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(op.Response, &resp)
	if resp.ID != "" {
		return resp.ID, nil
	}
	var listDoc struct {
		ServiceAccounts []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"serviceAccounts"`
	}
	lCode, lRaw, lErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/serviceAccounts?accountId="+url.QueryEscape(accountID)+"&pageSize=1000", bearer, nil, nil, &listDoc)
	if lErr != nil || lCode != http.StatusOK {
		return "", fmt.Errorf("ServiceAccount.List after create HTTP %d: %s (err=%v)", lCode, truncateMsg(lRaw), lErr)
	}
	for _, s := range listDoc.ServiceAccounts {
		if s.Name == name {
			return s.ID, nil
		}
	}
	return "", fmt.Errorf("ServiceAccount.Create %s succeeded but SA not found in List", name)
}

func createProjectRole(ctx context.Context, kc *kanameClients, bearer, accountID, name string, verbs []string) (string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/roles", bearer, nil, map[string]any{
		"accountId":   accountID,
		"name":        name,
		"description": "R4 two-kind E2E role",
		"rules": []map[string]any{
			{"module": "iam", "resources": []string{"project"}, "verbs": verbs},
		},
	}, &op)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("Role.Create %s HTTP %d: %s (err=%v)", name, code, truncateMsg(raw), err)
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return "", err
	}
	var resp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(op.Response, &resp)
	if resp.ID != "" {
		return resp.ID, nil
	}
	var listDoc struct {
		Roles []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			AccountID string `json:"accountId"`
		} `json:"roles"`
	}
	lCode, lRaw, lErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/roles?accountId="+url.QueryEscape(accountID)+"&pageSize=1000", bearer, nil, nil, &listDoc)
	if lErr != nil || lCode != http.StatusOK {
		return "", fmt.Errorf("Role.List after create HTTP %d: %s (err=%v)", lCode, truncateMsg(lRaw), lErr)
	}
	for _, r := range listDoc.Roles {
		if r.Name == name && r.AccountID == accountID {
			return r.ID, nil
		}
	}
	return "", fmt.Errorf("Role.Create %s succeeded but role not found in List", name)
}

func createAccessBinding(ctx context.Context, kc *kanameClients, bearer, saID, roleID, scopeType, scopeID string) (string, error) {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodPost, kc.publicURL+"/iam/v1/accessBindings", bearer, nil, map[string]any{
		"subjectType": "service_account",
		"subjectId":   saID,
		"roleId":      roleID,
		"scopeType":   scopeType,
		"scopeId":     scopeID,
		"target":      map[string]any{"allInScope": map[string]any{}},
	}, &op)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("AccessBinding.Create HTTP %d: %s (err=%v)", code, truncateMsg(raw), err)
	}
	op, err = kc.awaitOp(ctx, bearer, op)
	if err != nil {
		return "", err
	}
	var resp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(op.Response, &resp)
	if resp.ID != "" {
		return resp.ID, nil
	}
	var listDoc struct {
		AccessBindings []struct {
			ID          string `json:"id"`
			SubjectType string `json:"subjectType"`
			SubjectID   string `json:"subjectId"`
			RoleID      string `json:"roleId"`
			ScopeType   string `json:"scopeType"`
			ScopeID     string `json:"scopeId"`
			Status      string `json:"status"`
		} `json:"accessBindings"`
	}
	filter := url.QueryEscape(fmt.Sprintf(`role="%s"`, roleID))
	lCode, lRaw, lErr := kc.doJSON(ctx, kc.publicHTTP, http.MethodGet,
		kc.publicURL+"/iam/v1/accessBindings?pageSize=1000&filter="+filter, bearer, nil, nil, &listDoc)
	if lErr != nil || lCode != http.StatusOK {
		return "", fmt.Errorf("AccessBinding.List after create HTTP %d: %s (err=%v)", lCode, truncateMsg(lRaw), lErr)
	}
	for _, b := range listDoc.AccessBindings {
		if b.SubjectID == saID && b.RoleID == roleID && b.ScopeType == scopeType && b.ScopeID == scopeID && b.Status == "ACTIVE" {
			return b.ID, nil
		}
	}
	return "", fmt.Errorf("AccessBinding.Create succeeded but binding not found in List")
}

func deleteAccessBinding(ctx context.Context, kc *kanameClients, bearer, bindingID string) error {
	var op apiOperation
	code, raw, err := kc.doJSON(ctx, kc.publicHTTP, http.MethodDelete, kc.publicURL+"/iam/v1/accessBindings/"+bindingID, bearer, nil, nil, &op)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("AccessBinding.Delete HTTP %d: %s (err=%v)", code, truncateMsg(raw), err)
	}
	_, err = kc.awaitOp(ctx, bearer, op)
	return err
}

func deployAllPodsParallel(ctx context.Context, kubeA, kubeB kubeCluster, audA, audB string) error {
	type podSpec struct {
		k   kubeCluster
		pod string
		sa  string
		aud string
	}
	specs := []podSpec{
		{kubeA, "probe", "probe", audA},
		{kubeA, "control", "control", audA},
		{kubeA, "unbound", "unbound", audA},
		{kubeA, "cross-aud", "probe", audB},
		{kubeA, "recreate-test", "recreate-test", audA},
		{kubeA, "recreate-nameonly", "recreate-nameonly", audA},
		{kubeB, "probe", "probe", audB},
		{kubeB, "cross-aud", "probe", audA},
	}
	var wg sync.WaitGroup
	errs := make([]error, len(specs))
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s podSpec) {
			defer wg.Done()
			errs[idx] = s.k.deployProbePod(ctx, e2eNamespace, s.pod, s.sa, s.aud, projectedTokenExpSeconds)
		}(i, sp)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func exchangeAndAssertProjectGet(ctx context.Context, k kubeCluster, podName, expectedSA, expectedProvider, projectID string) (probeTokenMeta, probeExchangeResp, error) {
	var meta probeTokenMeta
	if err := k.probeCall(ctx, e2eNamespace, podName, http.MethodGet, "/token-meta", nil, &meta); err != nil {
		return meta, probeExchangeResp{}, err
	}
	var exch probeExchangeResp
	if err := k.probeCall(ctx, e2eNamespace, podName, http.MethodPost, "/exchange", map[string]any{"store": true}, &exch); err != nil {
		return meta, exch, err
	}
	if exch.HTTPStatus != http.StatusOK {
		return meta, exch, fmt.Errorf("exchange %s/%s failed: HTTP %d code=%s desc=%s", k.Name, podName, exch.HTTPStatus, exch.ErrorCode, exch.ErrorDescription)
	}
	if exch.Subject != expectedSA || exch.PrincipalType != "service_account" || exch.FedMode != "r4_provider_ref" || exch.FedProvider != expectedProvider || exch.JTI == "" || exch.ExpiresIn <= 0 || exch.ExpiresIn > 300 {
		return meta, exch, fmt.Errorf("unexpected exchanged JWT claims for %s/%s: %+v", k.Name, podName, exch)
	}
	var getResp probeProjectGetResp
	if err := k.probeCall(ctx, e2eNamespace, podName, http.MethodPost, "/project-get", map[string]any{"project_id": projectID}, &getResp); err != nil {
		return meta, exch, err
	}
	if getResp.HTTPStatus != http.StatusOK || getResp.ProjectID != projectID {
		return meta, exch, fmt.Errorf("Project.Get from %s/%s failed: %+v", k.Name, podName, getResp)
	}
	return meta, exch, nil
}

func runProjectMatrix(ctx context.Context, kc *kanameClients, kubeA, kubeB kubeCluster, ownerATok, ownerBTok, saA, saB, prjA, prjB string) ([]matrixRow, error) {
	type cell struct {
		caller     string
		k          kubeCluster
		saID       string
		targetName string
		projectID  string
		ownerTok   string
		wantGet    int
		wantUpd    int
		wantChkGet bool
		wantChkUpd bool
	}
	cells := []cell{
		{"kind-a/probe (SA A)", kubeA, saA, "Project A", prjA, ownerATok, http.StatusOK, http.StatusForbidden, true, false},
		{"kind-a/probe (SA A)", kubeA, saA, "Project B", prjB, ownerBTok, http.StatusForbidden, http.StatusForbidden, false, false},
		{"kind-b/probe (SA B)", kubeB, saB, "Project A", prjA, ownerATok, http.StatusForbidden, http.StatusForbidden, false, false},
		{"kind-b/probe (SA B)", kubeB, saB, "Project B", prjB, ownerBTok, http.StatusOK, http.StatusOK, true, true},
	}

	rows := make([]matrixRow, 0, len(cells))
	for _, c := range cells {
		ownerDescBefore, err := getProjectDescriptionAsOwner(ctx, kc, c.ownerTok, c.projectID)
		if err != nil {
			return nil, fmt.Errorf("owner control pre-read %s: %w", c.targetName, err)
		}
		var getResp probeProjectGetResp
		if err := c.k.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": c.projectID}, &getResp); err != nil {
			return nil, err
		}
		if c.wantGet == http.StatusOK {
			if getResp.HTTPStatus != http.StatusOK {
				return nil, fmt.Errorf("matrix %s -> %s Get: got %d want 200", c.caller, c.targetName, getResp.HTTPStatus)
			}
		} else {
			if (getResp.HTTPStatus != http.StatusForbidden && getResp.HTTPStatus != http.StatusNotFound) || getResp.Name != "" || getResp.Description != "" {
				return nil, fmt.Errorf("matrix %s -> %s Get: expected deny (403/404, zero leak), got status=%d name=%q desc=%q",
					c.caller, c.targetName, getResp.HTTPStatus, getResp.Name, getResp.Description)
			}
		}
		desc := "matrix-update-" + c.targetName
		var updResp probeProjectUpdateResp
		if err := c.k.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-update", map[string]any{"project_id": c.projectID, "description": desc}, &updResp); err != nil {
			return nil, err
		}
		if c.wantUpd == http.StatusOK {
			if updResp.HTTPStatus != http.StatusOK {
				return nil, fmt.Errorf("matrix %s -> %s Update: got %d want 200", c.caller, c.targetName, updResp.HTTPStatus)
			}
		} else {
			if updResp.HTTPStatus != http.StatusForbidden && updResp.HTTPStatus != http.StatusNotFound {
				return nil, fmt.Errorf("matrix %s -> %s Update: expected deny (403/404), got %d", c.caller, c.targetName, updResp.HTTPStatus)
			}
		}
		mutationNote := "owner_control_read_unchanged"
		if c.wantUpd == http.StatusOK {
			if !updResp.OperationDone || updResp.OperationError != 0 {
				return nil, fmt.Errorf("matrix %s -> %s Update op incomplete/failed: %+v", c.caller, c.targetName, updResp)
			}
			var verifyGet probeProjectGetResp
			if err := c.k.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/project-get", map[string]any{"project_id": c.projectID}, &verifyGet); err != nil {
				return nil, err
			}
			if verifyGet.Description != desc {
				return nil, fmt.Errorf("matrix %s -> %s Update readback mismatch: got %q want %q", c.caller, c.targetName, verifyGet.Description, desc)
			}
			mutationNote = "op=" + updResp.OperationID + " readback=matched"
		} else {
			ownerDescAfter, err := getProjectDescriptionAsOwner(ctx, kc, c.ownerTok, c.projectID)
			if err != nil {
				return nil, fmt.Errorf("owner control post-read %s: %w", c.targetName, err)
			}
			if ownerDescAfter != ownerDescBefore {
				return nil, fmt.Errorf("matrix %s -> %s forbidden Update mutated description: before=%q after=%q",
					c.caller, c.targetName, ownerDescBefore, ownerDescAfter)
			}
		}
		chkGet, err := kc.internalCheck(ctx, "service_account:"+c.saID, "v_get", "project:"+c.projectID)
		if err != nil {
			return nil, err
		}
		chkUpd, err := kc.internalCheck(ctx, "service_account:"+c.saID, "v_update", "project:"+c.projectID)
		if err != nil {
			return nil, err
		}
		if chkGet != c.wantChkGet || chkUpd != c.wantChkUpd {
			return nil, fmt.Errorf("InternalIAMService.Check mismatch for %s -> %s: v_get=%v (want %v) v_update=%v (want %v)",
				c.caller, c.targetName, chkGet, c.wantChkGet, chkUpd, c.wantChkUpd)
		}
		rows = append(rows, matrixRow{
			Caller:         c.caller,
			TargetProject:  c.targetName,
			GetHTTPStatus:  getResp.HTTPStatus,
			GetExpected:    httpStatusLabel(c.wantGet),
			UpdHTTPStatus:  updResp.HTTPStatus,
			UpdExpected:    httpStatusLabel(c.wantUpd),
			CheckVGet:      chkGet,
			CheckVUpdate:   chkUpd,
			MutationProven: mutationNote,
		})
	}
	return rows, nil
}

type roleFlipConvergenceResult struct {
	ElapsedMs                   int64
	CheckDeniedElapsedMs        int64
	DirectUpdateDeniedElapsedMs int64
	Attempts                    int
	CheckAllowed                bool
	UpdateResp                  probeProjectUpdateResp
	Observations                []roleFlipObservation
}

func waitForRoleFlipConvergence(
	ctx context.Context,
	timeout time.Duration,
	pollInterval time.Duration,
	wantAllowed bool,
	expectedJTI string,
	checkFn func(context.Context) (bool, error),
	updateFn func(context.Context) (probeProjectUpdateResp, error),
) (roleFlipConvergenceResult, error) {
	if timeout <= 0 {
		if wantAllowed {
			timeout = roleFlipConvergenceTimeout
		} else {
			timeout = roleRevokeConvergenceTimeout
		}
	}
	if pollInterval <= 0 {
		pollInterval = roleFlipPollInterval
	}
	started := time.Now()
	deadline := started.Add(timeout)

	var (
		attempts             int
		lastCheck            bool
		lastResp             probeProjectUpdateResp
		hadUpdate            bool
		observations         []roleFlipObservation
		firstCheckDeniedMs   int64 = -1
		firstUpdateDeniedMs  int64 = -1
		consecutiveSustained int
	)
	for {
		attempts++
		chkAllowed, err := checkFn(ctx)
		if err != nil {
			return roleFlipConvergenceResult{Attempts: attempts, Observations: observations}, fmt.Errorf("InternalIAMService.Check attempt %d: %w", attempts, err)
		}
		lastCheck = chkAllowed
		checkElapsed := max(time.Since(started).Milliseconds(), int64(0))
		obs := roleFlipObservation{
			Attempt:      attempts,
			ElapsedMs:    checkElapsed,
			CheckAllowed: chkAllowed,
		}

		// Probe direct ProjectService.Update independently on EVERY attempt (both grant
		// AND revoke) so direct API lag behind Check is measured rather than masked.
		updResp, err := updateFn(ctx)
		if err != nil {
			observations = append(observations, obs)
			return roleFlipConvergenceResult{Attempts: attempts, Observations: observations}, fmt.Errorf("ProjectService.Update attempt %d: %w", attempts, err)
		}
		hadUpdate = true
		lastResp = updResp
		updateElapsed := max(time.Since(started).Milliseconds(), int64(0))
		obs.UpdateCalled = true
		obs.HTTPStatus = updResp.HTTPStatus
		obs.OperationDone = updResp.OperationDone
		obs.OperationError = updResp.OperationError
		obs.ActiveJTI = updResp.ActiveJTI
		obs.ElapsedMs = updateElapsed
		observations = append(observations, obs)

		if updResp.ActiveJTI != expectedJTI {
			return roleFlipConvergenceResult{Attempts: attempts, Observations: observations}, fmt.Errorf("role flip active JTI changed unexpectedly on attempt %d: got %q want %q",
				attempts, updResp.ActiveJTI, expectedJTI)
		}

		// A late successful observation cannot satisfy the convergence budget.
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return roleFlipConvergenceResult{Attempts: attempts, Observations: observations}, fmt.Errorf(
				"timed out after %s (%d attempts) waiting for wantAllowed=%v on jti=%s: last Check=%v, updateCalled=%v, lastUpdate={status=%d done=%v opErr=%d msg=%q}",
				timeout, attempts, wantAllowed, expectedJTI, lastCheck, hadUpdate,
				lastResp.HTTPStatus, lastResp.OperationDone, lastResp.OperationError, lastResp.ErrorMsg,
			)
		}

		if wantAllowed {
			if chkAllowed && updResp.HTTPStatus == http.StatusOK && updResp.OperationDone && updResp.OperationError == 0 {
				return roleFlipConvergenceResult{
					ElapsedMs:    obs.ElapsedMs,
					Attempts:     attempts,
					CheckAllowed: chkAllowed,
					UpdateResp:   updResp,
					Observations: observations,
				}, nil
			}
		} else {
			if !chkAllowed {
				if firstCheckDeniedMs < 0 {
					firstCheckDeniedMs = checkElapsed
				}
			} else {
				firstCheckDeniedMs = -1
			}
			if updResp.HTTPStatus == http.StatusForbidden {
				if firstUpdateDeniedMs < 0 {
					firstUpdateDeniedMs = updateElapsed
				}
			} else {
				firstUpdateDeniedMs = -1
			}
			if !chkAllowed && updResp.HTTPStatus == http.StatusForbidden {
				consecutiveSustained++
				if consecutiveSustained >= 2 {
					return roleFlipConvergenceResult{
						ElapsedMs:                   obs.ElapsedMs,
						CheckDeniedElapsedMs:        firstCheckDeniedMs,
						DirectUpdateDeniedElapsedMs: firstUpdateDeniedMs,
						Attempts:                    attempts,
						CheckAllowed:                chkAllowed,
						UpdateResp:                  updResp,
						Observations:                observations,
					}, nil
				}
			} else {
				consecutiveSustained = 0
			}
		}

		waitFor := min(pollInterval, remaining)
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return roleFlipConvergenceResult{Attempts: attempts, Observations: observations}, ctx.Err()
		case <-timer.C:
		}
	}
}

func httpStatusLabel(code int) string {
	if code == http.StatusOK {
		return "ALLOW"
	}
	return "DENY"
}

func runNegativeAndResilienceChecks(ctx context.Context, kc *kanameClients, kubeA, kubeB kubeCluster, audA, saA, prjA, firstJTI string, rep *e2eReport) error {
	// 1. Cross-audience rejections in both directions.
	var crossA, crossB, unbound probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "cross-aud", http.MethodPost, "/exchange", map[string]any{"store": false}, &crossA); err != nil {
		return err
	}
	if err := kubeB.probeCall(ctx, e2eNamespace, "cross-aud", http.MethodPost, "/exchange", map[string]any{"store": false}, &crossB); err != nil {
		return err
	}
	if err := kubeA.probeCall(ctx, e2eNamespace, "unbound", http.MethodPost, "/exchange", map[string]any{"store": false}, &unbound); err != nil {
		return err
	}
	rep.NegativeChecks.CrossAudienceARejected = (crossA.HTTPStatus == http.StatusBadRequest || crossA.HTTPStatus == http.StatusUnauthorized)
	rep.NegativeChecks.CrossAudienceBRejected = (crossB.HTTPStatus == http.StatusBadRequest || crossB.HTTPStatus == http.StatusUnauthorized)
	rep.NegativeChecks.UnboundKSARejected = (unbound.HTTPStatus == http.StatusBadRequest || unbound.HTTPStatus == http.StatusUnauthorized)
	if !rep.NegativeChecks.CrossAudienceARejected || !rep.NegativeChecks.CrossAudienceBRejected || !rep.NegativeChecks.UnboundKSARejected {
		return fmt.Errorf("isolation checks failed: crossA=%d crossB=%d unbound=%d", crossA.HTTPStatus, crossB.HTTPStatus, unbound.HTTPStatus)
	}

	// 2. Untrusted TLS & redirect refusal from real Pod.
	var tlsNeg, redirNeg probeTransportNegResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/test-untrusted-tls",
		map[string]any{"target_url": "https://sink.e2e.internal:18445/iam/v1/token"}, &tlsNeg); err != nil {
		return err
	}
	if err := kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/test-redirect-refusal",
		map[string]any{"target_url": "https://sink.e2e.internal:18444/redirect-trap"}, &redirNeg); err != nil {
		return err
	}
	var redirStats struct {
		TrapHits     int64 `json:"trap_hits"`
		CapturedHits int64 `json:"captured_hits"`
	}
	if _, _, err := kc.doJSON(ctx, kc.sinkHTTP, http.MethodGet, kc.sinkURL+"/redirect/stats", "", nil, nil, &redirStats); err != nil {
		return err
	}
	rep.NegativeChecks.UntrustedTLSRejected = tlsNeg.Rejected
	rep.NegativeChecks.RedirectRefused = redirNeg.Rejected
	rep.NegativeChecks.RedirectCapturedHits = redirStats.CapturedHits
	if !tlsNeg.Rejected || !redirNeg.Rejected || redirStats.TrapHits < 1 || redirStats.CapturedHits != 0 {
		return fmt.Errorf("transport negative checks failed: tls=%+v redir=%+v stats=%+v", tlsNeg, redirNeg, redirStats)
	}

	// 3. Replay retry (same valid projected JWT -> distinct internal jti).
	var replayExch probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/exchange", map[string]any{"store": false}, &replayExch); err != nil {
		return err
	}
	rep.NegativeChecks.ReplayRetryDistinctJTI = (replayExch.HTTPStatus == http.StatusOK && replayExch.JTI != "" && replayExch.JTI != firstJTI)
	if !rep.NegativeChecks.ReplayRetryDistinctJTI {
		return fmt.Errorf("replay retry failed: status=%d jti=%s first=%s", replayExch.HTTPStatus, replayExch.JTI, firstJTI)
	}

	// 4. Recreated KSA with identical name gets a new UID and MUST be rejected!
	var beforeRecreate probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "recreate-test", http.MethodPost, "/exchange", map[string]any{"store": false}, &beforeRecreate); err != nil {
		return err
	}
	if beforeRecreate.HTTPStatus != http.StatusOK {
		return fmt.Errorf("recreate-test initial exchange failed: HTTP %d", beforeRecreate.HTTPStatus)
	}
	if _, err := kubeA.kubectl(ctx, "", "-n", e2eNamespace, "delete", "pod", "recreate-test", "--force", "--grace-period=0"); err != nil {
		return err
	}
	if _, err := kubeA.kubectl(ctx, "", "-n", e2eNamespace, "delete", "sa", "recreate-test"); err != nil {
		return err
	}
	newUID, err := kubeA.ensureServiceAccount(ctx, e2eNamespace, "recreate-test")
	if err != nil {
		return err
	}
	rep.NegativeChecks.RecreatedNewUID = newUID
	if newUID == rep.NegativeChecks.RecreatedOldUID {
		return errors.New("recreated KSA unexpectedly had identical UID")
	}
	if err := kubeA.deployProbePod(ctx, e2eNamespace, "recreate-test", "recreate-test", audA, projectedTokenExpSeconds); err != nil {
		return err
	}
	var afterRecreate probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "recreate-test", http.MethodPost, "/exchange", map[string]any{"store": false}, &afterRecreate); err != nil {
		return err
	}
	rep.NegativeChecks.RecreatedKSARejected = (afterRecreate.HTTPStatus == http.StatusBadRequest || afterRecreate.HTTPStatus == http.StatusUnauthorized)
	if !rep.NegativeChecks.RecreatedKSARejected {
		return fmt.Errorf("recreated KSA should be rejected, got HTTP %d", afterRecreate.HTTPStatus)
	}

	// 4b. Name-only KSA recreation (serviceAccountUid == ""): recreated KSA with identical name
	// gets a new UID and MUST SUCCEED in explicit name-only mode (kaname#1186)!
	var beforeNameOnly probeExchangeResp
	if err := kubeA.probeCall(ctx, e2eNamespace, "recreate-nameonly", http.MethodPost, "/exchange", map[string]any{"store": false}, &beforeNameOnly); err != nil {
		return err
	}
	if beforeNameOnly.HTTPStatus != http.StatusOK {
		return fmt.Errorf("recreate-nameonly initial exchange failed: HTTP %d", beforeNameOnly.HTTPStatus)
	}
	if _, err := kubeA.kubectl(ctx, "", "-n", e2eNamespace, "delete", "pod", "recreate-nameonly", "--force", "--grace-period=0"); err != nil {
		return err
	}
	if _, err := kubeA.kubectl(ctx, "", "-n", e2eNamespace, "delete", "sa", "recreate-nameonly"); err != nil {
		return err
	}
	newNameOnlyUID, err := kubeA.ensureServiceAccount(ctx, e2eNamespace, "recreate-nameonly")
	if err != nil {
		return err
	}
	rep.IdentityProviderContract.NameOnlyNewUID = newNameOnlyUID
	if newNameOnlyUID == rep.IdentityProviderContract.NameOnlyOldUID {
		return errors.New("recreated name-only KSA unexpectedly had identical UID")
	}
	if err := kubeA.deployProbePod(ctx, e2eNamespace, "recreate-nameonly", "recreate-nameonly", audA, projectedTokenExpSeconds); err != nil {
		return err
	}
	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeA, "recreate-nameonly", saA, rep.ProviderAID, prjA); err != nil {
		return fmt.Errorf("recreated name-only KSA should succeed with new UID, got error: %w", err)
	}
	rep.IdentityProviderContract.NameOnlyKSARecreateAllowed = true

	// 4c. Strict raw HTTP RFC 8693 contract without SDK from BOTH kind-a/probe and kind-b/probe!
	if err := kubeA.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/test-rfc8693-contract", nil, &rep.IdentityProviderContract.RFC8693KindA); err != nil {
		return fmt.Errorf("RFC 8693 HTTP contract check on kind-a: %w", err)
	}
	if !rep.IdentityProviderContract.RFC8693KindA.Passed {
		return fmt.Errorf("RFC 8693 HTTP contract failed on kind-a: %+v", rep.IdentityProviderContract.RFC8693KindA)
	}
	if err := kubeB.probeCall(ctx, e2eNamespace, "probe", http.MethodPost, "/test-rfc8693-contract", nil, &rep.IdentityProviderContract.RFC8693KindB); err != nil {
		return fmt.Errorf("RFC 8693 HTTP contract check on kind-b: %w", err)
	}
	if !rep.IdentityProviderContract.RFC8693KindB.Passed {
		return fmt.Errorf("RFC 8693 HTTP contract failed on kind-b: %+v", rep.IdentityProviderContract.RFC8693KindB)
	}

	// 5. Pod delete + recreate without static secrets (control Pod on kind-a).
	if _, err := kubeA.kubectl(ctx, "", "-n", e2eNamespace, "delete", "pod", "control", "--force", "--grace-period=0"); err != nil {
		return err
	}
	if err := kubeA.deployProbePod(ctx, e2eNamespace, "control", "control", audA, projectedTokenExpSeconds); err != nil {
		return err
	}
	if _, _, err := exchangeAndAssertProjectGet(ctx, kubeA, "control", saA, rep.ProviderAID, prjA); err != nil {
		return fmt.Errorf("recreated control Pod exchange failed: %w", err)
	}
	rep.NegativeChecks.PodRestartRecovered = true
	return nil
}

func waitForRotationsParallel(
	ctx context.Context,
	kubeA, kubeB kubeCluster,
	saA, saB, provA, provB, prjA, prjB string,
	rotations int,
	rep *e2eReport,
) error {
	var wg sync.WaitGroup
	var errA, errB error
	var samplesA, samplesB []rotationSample

	wg.Add(2)
	go func() {
		defer wg.Done()
		samplesA, errA = waitClusterRotations(ctx, kubeA, saA, provA, prjA, rep.RotationsKindA[0].TokenSHA256, rotations)
	}()
	go func() {
		defer wg.Done()
		samplesB, errB = waitClusterRotations(ctx, kubeB, saB, provB, prjB, rep.RotationsKindB[0].TokenSHA256, rotations)
	}()
	wg.Wait()
	rep.RotationsKindA = append(rep.RotationsKindA, samplesA...)
	rep.RotationsKindB = append(rep.RotationsKindB, samplesB...)
	return errors.Join(errA, errB)
}

func waitClusterRotations(ctx context.Context, k kubeCluster, saID, providerID, projectID, lastSHA string, rotations int) ([]rotationSample, error) {
	out := make([]rotationSample, 0, rotations)
	prevSHA := lastSHA
	for r := 1; r <= rotations; r++ {
		log.Printf("  [%s] waiting for real kubelet projected token rotation %d/%d (prev sha=%s)...", k.Name, r, rotations, prevSHA)
		for {
			select {
			case <-ctx.Done():
				return out, fmt.Errorf("%s timed out waiting for rotation %d/%d: %w", k.Name, r, rotations, ctx.Err())
			case <-time.After(10 * time.Second):
			}
			var meta probeTokenMeta
			if err := k.probeCall(ctx, e2eNamespace, "probe", http.MethodGet, "/token-meta", nil, &meta); err != nil {
				return out, err
			}
			if meta.SHA256Prefix != "" && meta.SHA256Prefix != prevSHA {
				_, exch, err := exchangeAndAssertProjectGet(ctx, k, "probe", saID, providerID, projectID)
				if err != nil {
					return out, fmt.Errorf("%s rotation %d exchange failed: %w", k.Name, r, err)
				}
				sample := rotationSample{
					Version:      fmt.Sprintf("v%d", r+1),
					ObservedAt:   time.Now().UTC().Format(time.RFC3339),
					TokenSHA256:  meta.SHA256Prefix,
					IAT:          meta.IAT,
					EXP:          meta.EXP,
					ExchangedJTI: exch.JTI,
					ProjectGetOK: true,
				}
				out = append(out, sample)
				prevSHA = meta.SHA256Prefix
				log.Printf("  [%s] rotation %d/%d observed: sha=%s iat=%d exp=%d new_jti=%s Project.Get=200",
					k.Name, r, rotations, meta.SHA256Prefix, meta.IAT, meta.EXP, exch.JTI)
				break
			}
		}
	}
	return out, nil
}

type pgSIEMRow struct {
	EventID         string
	Status          string
	HasSentAt       bool
	ReceiptID       string
	ReceiptStream   string
	ReceiptChecksum string
	LastError       string
}

type expectedSIEMEvent struct {
	EventID        string
	ReceiptID      string
	Stream         string
	ChecksumSHA256 string
}

type pgSIEMSummary struct {
	OutboxTotal          int
	Sent                 int
	Pending              int
	InvalidReceiptErrors int
	NonEmptyErrors       int
	VerifiedExpectedIDs  int
	VerifiedReceipts     int
}

func evaluateSIEMOutboxSnapshot(expected []expectedSIEMEvent, rows []pgSIEMRow) (pgSIEMSummary, error) {
	var sum pgSIEMSummary
	sum.OutboxTotal = len(rows)
	sentByID := make(map[string]pgSIEMRow, len(rows))
	for _, r := range rows {
		if strings.Contains(r.LastError, "invalid_receipt") || strings.Contains(r.LastError, "receipt_checksum_mismatch") || strings.Contains(r.LastError, "missing_receipt") || strings.Contains(r.LastError, "incomplete_durable_receipt") {
			sum.InvalidReceiptErrors++
		}
		if strings.TrimSpace(r.LastError) != "" {
			sum.NonEmptyErrors++
		}
		if r.Status == "sent" && r.HasSentAt &&
			strings.TrimSpace(r.ReceiptID) != "" &&
			strings.TrimSpace(r.ReceiptStream) != "" &&
			strings.TrimSpace(r.ReceiptChecksum) != "" &&
			strings.TrimSpace(r.LastError) == "" {
			sum.Sent++
			sentByID[r.EventID] = r
		} else {
			sum.Pending++
		}
	}

	if len(expected) == 0 {
		return sum, errors.New("no expected SIEM event_ids received by sink")
	}
	if sum.OutboxTotal == 0 {
		return sum, errors.New("PostgreSQL kaname.audit_outbox is empty")
	}

	seenExpected := make(map[string]struct{}, len(expected))
	var missing []string
	var mismatched []string
	for _, ev := range expected {
		if _, dup := seenExpected[ev.EventID]; dup {
			continue
		}
		seenExpected[ev.EventID] = struct{}{}
		row, ok := sentByID[ev.EventID]
		if !ok {
			missing = append(missing, ev.EventID)
			continue
		}
		sum.VerifiedExpectedIDs++
		if (ev.ReceiptID != "" && row.ReceiptID != ev.ReceiptID) ||
			(ev.Stream != "" && row.ReceiptStream != ev.Stream) ||
			(ev.ChecksumSHA256 != "" && row.ReceiptChecksum != ev.ChecksumSHA256) {
			mismatched = append(mismatched, ev.EventID)
			continue
		}
		sum.VerifiedReceipts++
	}

	if sum.InvalidReceiptErrors > 0 {
		return sum, fmt.Errorf("PostgreSQL SIEM delivery recorded %d invalid_receipt error(s) (sent=%d pending=%d total=%d)",
			sum.InvalidReceiptErrors, sum.Sent, sum.Pending, sum.OutboxTotal)
	}
	if sum.NonEmptyErrors > 0 {
		return sum, fmt.Errorf("PostgreSQL SIEM delivery has %d row(s) with non-empty last_error (sent=%d pending=%d total=%d)",
			sum.NonEmptyErrors, sum.Sent, sum.Pending, sum.OutboxTotal)
	}
	if sum.Pending > 0 || sum.Sent != sum.OutboxTotal {
		return sum, fmt.Errorf("PostgreSQL SIEM delivery queue not drained or missing durable receipt fields: total=%d sent=%d pending=%d",
			sum.OutboxTotal, sum.Sent, sum.Pending)
	}
	if len(missing) > 0 {
		return sum, fmt.Errorf("PostgreSQL SIEM delivery missing persisted sent receipt for %d expected event_id(s), first=%s",
			len(missing), missing[0])
	}
	if len(mismatched) > 0 {
		return sum, fmt.Errorf("PostgreSQL SIEM delivery receipt_id/stream/checksum mismatch for %d event_id(s), first=%s",
			len(mismatched), mismatched[0])
	}
	if sum.VerifiedExpectedIDs != sum.OutboxTotal || sum.VerifiedReceipts != sum.OutboxTotal {
		return sum, fmt.Errorf("PostgreSQL outbox count (%d) does not match verified sink unique event_ids (%d) / durable receipts (%d)",
			sum.OutboxTotal, sum.VerifiedExpectedIDs, sum.VerifiedReceipts)
	}
	return sum, nil
}

func queryPGSIEMOutbox(ctx context.Context, pool *pgxpool.Pool, sinkName string) ([]pgSIEMRow, error) {
	rows, err := pool.Query(ctx, `
SELECT o.id,
       COALESCE(d.status, 'missing') AS status,
       d.sent_at IS NOT NULL AS has_sent_at,
       COALESCE(d.receipt_id, '') AS receipt_id,
       COALESCE(d.receipt_stream, '') AS receipt_stream,
       COALESCE(d.receipt_checksum, '') AS receipt_checksum,
       COALESCE(d.last_error, '') AS last_error
  FROM kaname.audit_outbox o
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.event_id = o.id AND d.sink_name = $1
 ORDER BY o.created_at ASC, o.id ASC`, sinkName)
	if err != nil {
		return nil, fmt.Errorf("query PostgreSQL audit_outbox_sink_deliveries: %w", err)
	}
	defer rows.Close()

	var out []pgSIEMRow
	for rows.Next() {
		var r pgSIEMRow
		if err := rows.Scan(&r.EventID, &r.Status, &r.HasSentAt, &r.ReceiptID, &r.ReceiptStream, &r.ReceiptChecksum, &r.LastError); err != nil {
			return nil, fmt.Errorf("scan audit_outbox_sink_deliveries row: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit_outbox_sink_deliveries rows: %w", err)
	}
	return out, nil
}

type sinkStatsEvent struct {
	EventID         string `json:"event_id"`
	EventType       string `json:"event_type"`
	TenantAccountID string `json:"tenant_account_id"`
	ReceiptID       string `json:"receipt_id"`
	Stream          string `json:"stream"`
	ChecksumSHA256  string `json:"checksum_sha256"`
}

func verifySIEMDelivery(ctx context.Context, kc *kanameClients, pgDSN, accountA, accountB string, rep *e2eReport) error {
	pool, err := pgxpool.New(ctx, pgDSN)
	if err != nil {
		return fmt.Errorf("connect PostgreSQL for SIEM outbox verification: %w", err)
	}
	defer pool.Close()

	deadline := time.Now().Add(45 * time.Second)
	var stats struct {
		UniqueEvents      int              `json:"unique_events"`
		WALRowsPersisted  int              `json:"wal_rows_persisted"`
		LogicalDuplicates int              `json:"logical_duplicates"`
		BatchesOK         int              `json:"batches_ok"`
		Failed503Count    int              `json:"failed_503_count"`
		RawSecretMatches  int              `json:"raw_secret_matches"`
		Events            []sinkStatsEvent `json:"events"`
	}
	var pgSummary pgSIEMSummary
	var lastPGErr error
	for time.Now().Before(deadline) {
		code, _, err := kc.doJSON(ctx, kc.sinkHTTP, http.MethodGet, kc.sinkURL+"/siem/stats", "", nil, nil, &stats)
		if err == nil && code == http.StatusOK && stats.Failed503Count >= 1 && hasRevokeAuditEvent(stats.Events) {
			pgRows, qErr := queryPGSIEMOutbox(ctx, pool, auditdelivery.DefaultSIEMSinkName)
			if qErr != nil {
				lastPGErr = qErr
			} else {
				expectedEvents := make([]expectedSIEMEvent, 0, len(stats.Events))
				for _, ev := range stats.Events {
					expectedEvents = append(expectedEvents, expectedSIEMEvent{
						EventID:        ev.EventID,
						ReceiptID:      ev.ReceiptID,
						Stream:         ev.Stream,
						ChecksumSHA256: ev.ChecksumSHA256,
					})
				}
				pgSummary, lastPGErr = evaluateSIEMOutboxSnapshot(expectedEvents, pgRows)
				if lastPGErr == nil {
					break
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if stats.RawSecretMatches != 0 {
		return fmt.Errorf("SIEM raw payload secret scan detected %d violation(s)", stats.RawSecretMatches)
	}
	if stats.LogicalDuplicates != 0 {
		return fmt.Errorf("SIEM persistent WAL recorded %d logical duplicate(s) (wal_rows=%d unique=%d)",
			stats.LogicalDuplicates, stats.WALRowsPersisted, stats.UniqueEvents)
	}
	if stats.Failed503Count < 1 {
		return errors.New("injected SIEM 503 transient failure was not exercised by Kaname shipper")
	}
	if lastPGErr != nil {
		return fmt.Errorf("authoritative PostgreSQL SIEM receipt verification failed: %w", lastPGErr)
	}
	if pgSummary.OutboxTotal == 0 {
		return errors.New("authoritative PostgreSQL SIEM receipt verification did not converge before deadline")
	}
	typeSet := make(map[string]struct{})
	var countA, countB int
	for _, ev := range stats.Events {
		typeSet[ev.EventType] = struct{}{}
		if ev.TenantAccountID == accountA {
			countA++
		}
		if ev.TenantAccountID == accountB {
			countB++
		}
	}
	types := make([]string, 0, len(typeSet))
	for t := range typeSet {
		types = append(types, t)
	}
	slices.Sort(types)
	rep.SIEMDelivery.UniqueEventsDelivered = stats.UniqueEvents
	rep.SIEMDelivery.WALRowsPersisted = stats.WALRowsPersisted
	rep.SIEMDelivery.LogicalDuplicates = stats.LogicalDuplicates
	rep.SIEMDelivery.Injected503Count = stats.Failed503Count
	rep.SIEMDelivery.RawSecretMatches = stats.RawSecretMatches
	rep.SIEMDelivery.ObservedEventTypes = types
	rep.SIEMDelivery.AccountAEventCount = countA
	rep.SIEMDelivery.AccountBEventCount = countB
	rep.SIEMDelivery.PGOutboxTotal = pgSummary.OutboxTotal
	rep.SIEMDelivery.PGSIEMSent = pgSummary.Sent
	rep.SIEMDelivery.PGSIEMPending = pgSummary.Pending
	rep.SIEMDelivery.PGInvalidReceiptErrors = pgSummary.InvalidReceiptErrors
	rep.SIEMDelivery.PGVerifiedEventIDs = pgSummary.VerifiedExpectedIDs
	rep.SIEMDelivery.PGVerifiedDurableFields = pgSummary.VerifiedReceipts

	if countA == 0 || countB == 0 || !hasRevokeAuditEvent(stats.Events) {
		return fmt.Errorf("SIEM audit chain incomplete: total=%d A=%d B=%d types=%v", stats.UniqueEvents, countA, countB, types)
	}
	log.Printf("  ok: SIEM delivered %d unique events (wal=%d dupes=%d, A=%d B=%d, recovered from %d injected 503s, PG outbox=%d sent=%d pending=%d verified_receipts=%d invalid_rcpt=%d, 0 secret hits)",
		stats.UniqueEvents, stats.WALRowsPersisted, stats.LogicalDuplicates, countA, countB, stats.Failed503Count,
		pgSummary.OutboxTotal, pgSummary.Sent, pgSummary.Pending, pgSummary.VerifiedReceipts, pgSummary.InvalidReceiptErrors)
	return nil
}

func hasRevokeAuditEvent(events []sinkStatsEvent) bool {
	for _, ev := range events {
		lower := strings.ToLower(ev.EventType)
		if strings.Contains(lower, "revoke") || strings.Contains(lower, "sa_key") {
			if strings.Contains(lower, "revoke") {
				return true
			}
		}
	}
	return false
}

func writeAndScanReports(reportDir string, rep *e2eReport) error {
	if err := os.MkdirAll(reportDir, 0750); err != nil { // #nosec G703 -- каталог отчёта задан оператором E2E-прогона
		return err
	}
	jsonBytes, err := json.MarshalIndent(rep, "", "  ") // #nosec G117 -- отчёт очищен и проверен на отсутствие секретов (countSecretMatches)
	if err != nil {
		return err
	}
	md := renderMarkdownReport(rep)
	if hits := countSecretMatches(jsonBytes) + countSecretMatches([]byte(md)); hits > 0 {
		return fmt.Errorf("sanitized proof report failed secret scan (%d matches)", hits)
	}
	rep.ReportSecretMatches = 0
	jsonBytes, _ = json.MarshalIndent(rep, "", "  ")                                              // #nosec G117 -- отчёт очищен и проверен на отсутствие секретов
	if err := os.WriteFile(filepath.Join(reportDir, "proof.json"), jsonBytes, 0600); err != nil { // #nosec G304,G703 -- запись очищенного отчёта E2E в каталог --report-dir
		return err
	}
	return os.WriteFile(filepath.Join(reportDir, "proof.txt"), []byte(md), 0600) // #nosec G304,G703 -- запись очищенного отчёта E2E в каталог --report-dir
}

func countSecretMatches(b []byte) int {
	return len(secretJWTRE.FindAll(b, -1)) + len(secretPrivKeyRE.FindAll(b, -1)) + len(secretBearerRE.FindAll(b, -1))
}

func renderMarkdownReport(r *e2eReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# R4 Two-Cluster `kind` Workload Federation E2E Proof\n\n")
	fmt.Fprintf(&b, "- **Verdict:** `%s`\n", r.Verdict)
	fmt.Fprintf(&b, "- **Window:** `%s` -> `%s` (`%ds`)\n", r.StartedAt, r.CompletedAt, r.DurationSeconds)
	fmt.Fprintf(&b, "- **Git SHA:** `%s`\n", r.GitSHA)
	fmt.Fprintf(&b, "- **Kaname binary SHA-256:** `%s`\n", r.KanameBinarySHA256)
	fmt.Fprintf(&b, "- **Migrator binary SHA-256:** `%s`\n", r.MigratorBinSHA256)
	fmt.Fprintf(&b, "- **Tooling:** `%s`, `kind-a=%s`, `kind-b=%s`\n", r.KindVersion, r.KindAVersion, r.KindBVersion)
	fmt.Fprintf(&b, "- **OIDC Issuers:** `kind-a=%s`, `kind-b=%s` (identical=`%v`, disjointKeys=`%v`)\n",
		r.KindAOIDCIssuer, r.KindBOIDCIssuer, r.IdenticalIssuer, r.DisjointClusterKeys)
	fmt.Fprintf(&b, "- **Cluster JWKs:** `kind-a=%v`, `kind-b=%v`\n\n", r.KindAKeyThumbprints, r.KindBKeyThumbprints)

	fmt.Fprintf(&b, "## Unified IdentityProviderService & RFC 8693 HTTP Contract\n\n")
	fmt.Fprintf(&b, "- Registered via `POST /iam/v1/identityProviders` (`purpose=WORKLOAD`): `%v`, `List(purpose=WORKLOAD)`: `%v`, `:test`: `%v`\n",
		r.IdentityProviderContract.RegisteredViaNewAPI, r.IdentityProviderContract.ListFilterVerified, r.IdentityProviderContract.TestEndpointVerified)
	fmt.Fprintf(&b, "- Backward compat `Account.Get`: `%v`, `Account.Update` unified store: `%v`, `HUMAN_LOGIN` ACR2 step-up refused: `%v`, cross-tenant `Get` denied: `%v`\n",
		r.IdentityProviderContract.AccountCompatGetMatched, r.IdentityProviderContract.AccountCompatUpdateUnified,
		r.IdentityProviderContract.HumanLoginStepUpRefused, r.IdentityProviderContract.CrossTenantIDPGetDenied)
	fmt.Fprintf(&b, "- KSA recreate modes: UID-pinned rejected=`%v` (`%s` -> `%s`), name-only allowed=`%v` (`%s` -> `%s`)\n",
		r.NegativeChecks.RecreatedKSARejected, r.NegativeChecks.RecreatedOldUID, r.NegativeChecks.RecreatedNewUID,
		r.IdentityProviderContract.NameOnlyKSARecreateAllowed, r.IdentityProviderContract.NameOnlyOldUID, r.IdentityProviderContract.NameOnlyNewUID)
	fmt.Fprintf(&b, "- Raw HTTP RFC 8693 contract without SDK: `kind-a` passed=`%v` (`Cache-Control=%s`, `token_type=%s`, `issued_token_type=%s`), `kind-b` passed=`%v`\n",
		r.IdentityProviderContract.RFC8693KindA.Passed, r.IdentityProviderContract.RFC8693KindA.CacheControl,
		r.IdentityProviderContract.RFC8693KindA.TokenType, r.IdentityProviderContract.RFC8693KindA.IssuedTokenType,
		r.IdentityProviderContract.RFC8693KindB.Passed)
	fmt.Fprintf(&b, "- Config 1 (1 Account + Shared SA + 2 links, identical `iss`/`sub`): passed=`%v` (distinctAud=`%v`, grantBoth=`%v`, revokeBoth=`%v`, revokeLinkAPreservedB=`%v`, rebindASucceededBeforeDisable=`%v`, disableProvADeniedActiveA=`%v`, disableProvADeniedFreshA=`%v`, disableProvAPreservedB=`%v`)\n",
		r.Config1SharedSA.Passed, r.Config1SharedSA.DistinctAudiences, r.Config1SharedSA.GrantRolePropagatedBoth,
		r.Config1SharedSA.RevokeRolePropagatedBoth, r.Config1SharedSA.RevokeLinkAPreservedB,
		r.Config1SharedSA.RebindLinkASucceededBeforeDisable, r.Config1SharedSA.DisableProviderADeniedActiveA,
		r.Config1SharedSA.DisableProviderADeniedFreshA, r.Config1SharedSA.DisableProviderAPreservedB)
	fmt.Fprintf(&b, "- Config 2 (1 Account + 2 SAs on same Project, identical `iss`/`sub`): passed=`%v` (RO `Get=%d`/`Update=%d` ownerUnchanged=`%v`, RW `Get=%d`/`Update=%d` readbackOK=`%v`)\n\n",
		r.Config2TwoSAs.Passed, r.Config2TwoSAs.ROGetStatus, r.Config2TwoSAs.ROUpdateStatus, r.Config2TwoSAs.OwnerControlUnchangedRO,
		r.Config2TwoSAs.RWGetStatus, r.Config2TwoSAs.RWUpdateStatus, r.Config2TwoSAs.RWMutationReadbackOK)

	fmt.Fprintf(&b, "## ProjectService Matrix (Config 3: Two Accounts) + InternalIAMService.Check\n\n")
	fmt.Fprintf(&b, "| Caller | Target | Get | Update | Check `v_get` | Check `v_update` | Mutation Proof |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, row := range r.ProjectMatrix {
		fmt.Fprintf(&b, "| %s | %s | %d (%s) | %d (%s) | `%v` | `%v` | `%s` |\n",
			row.Caller, row.TargetProject, row.GetHTTPStatus, row.GetExpected, row.UpdHTTPStatus, row.UpdExpected,
			row.CheckVGet, row.CheckVUpdate, row.MutationProven)
	}

	fmt.Fprintf(&b, "\n## Live Permission Flip (Same Active Token)\n\n")
	fmt.Fprintf(&b, "- Active JTI: `%s` (grant deadline: `%dms`, revoke SLA: `%dms`)\n",
		r.LiveRoleFlip.SameActiveJTI, r.LiveRoleFlip.ConvergenceTimeoutMs, r.LiveRoleFlip.RevokeTimeoutMs)
	fmt.Fprintf(&b, "- Before grant: `Check=%v`, `Project.Update=%d`, unchanged readback=`%v`\n",
		r.LiveRoleFlip.BeforeGrantCheckAllowed, r.LiveRoleFlip.BeforeGrantStatus, r.LiveRoleFlip.BeforeGrantDescUnchanged)
	fmt.Fprintf(&b, "- After grant: `Check=%v`, `Project.Update=%d`, converged in **`%dms`** (`%d` attempt(s), observations=`%d`), readback=`%s`\n",
		r.LiveRoleFlip.AfterGrantCheckAllowed, r.LiveRoleFlip.AfterGrantStatus, r.LiveRoleFlip.GrantConvergenceMs, r.LiveRoleFlip.GrantAttempts, len(r.LiveRoleFlip.GrantObservations), r.LiveRoleFlip.AfterGrantDescRead)
	fmt.Fprintf(&b, "- After delete: `Check=%v`, `Project.Update=%d`, independent check denied in **`%dms`**, direct Update denied in **`%dms`**, sustained denial in **`%dms`** (`%d` attempt(s), observations=`%d`), unchanged readback=`%v`\n",
		r.LiveRoleFlip.AfterDeleteCheckAllowed, r.LiveRoleFlip.AfterDeleteStatus,
		r.LiveRoleFlip.RevokeCheckDeniedMs, r.LiveRoleFlip.RevokeDirectUpdateDeniedMs,
		r.LiveRoleFlip.RevokeConvergenceMs, r.LiveRoleFlip.RevokeAttempts, len(r.LiveRoleFlip.RevokeObservations), r.LiveRoleFlip.AfterDeleteDescUnchanged)
	fmt.Fprintf(&b, "- Read still allowed: `%v`; `kind-b` unaffected: `%v`\n\n", r.LiveRoleFlip.ReadStillAllowed, r.LiveRoleFlip.KindBUnaffected)

	fmt.Fprintf(&b, "## Real Kubelet Projected Token Rotations\n\n")
	fmt.Fprintf(&b, "| Cluster | Version | Observed At | Token SHA-256 Prefix | `iat` | `exp` | Exchanged JTI | `Project.Get` |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, s := range r.RotationsKindA {
		fmt.Fprintf(&b, "| `kind-a` | %s | `%s` | `%s` | %d | %d | `%s` | `%v` |\n",
			s.Version, s.ObservedAt, s.TokenSHA256, s.IAT, s.EXP, s.ExchangedJTI, s.ProjectGetOK)
	}
	for _, s := range r.RotationsKindB {
		fmt.Fprintf(&b, "| `kind-b` | %s | `%s` | `%s` | %d | %d | `%s` | `%v` |\n",
			s.Version, s.ObservedAt, s.TokenSHA256, s.IAT, s.EXP, s.ExchangedJTI, s.ProjectGetOK)
	}

	fmt.Fprintf(&b, "\n## Targeted Revocation & Positive Controls\n\n")
	fmt.Fprintf(&b, "- Revoked key: `%s`, active JTI: `%s`\n", r.TargetedRevocation.RevokedKeyID, r.TargetedRevocation.ActiveJTIBeforeRevoke)
	fmt.Fprintf(&b, "- Projected JWT proof: pre-revoke `sha=%s` (`iat=%d`) denied=`%v`; brand-new post-revoke Pod `sha=%s` (`iat=%d`) denied=`%v`\n",
		r.TargetedRevocation.PreRevokeProjectedSHA256, r.TargetedRevocation.PreRevokeProjectedIAT, r.IdentityProviderContract.RevokedOldProjectedDenied,
		r.TargetedRevocation.PostRevokeFreshProjectedSHA256, r.TargetedRevocation.PostRevokeFreshProjectedIAT, r.TargetedRevocation.FreshExchangeDenied)
	fmt.Fprintf(&b, "- Commit-to-denial latency: **`%dms`** (HTTP `%d`)\n",
		r.TargetedRevocation.CommitToDenyMs, r.TargetedRevocation.ActiveTokenHTTPStatus)
	fmt.Fprintf(&b, "- Positive controls: sibling binding on same SA (`kind-a/control`)=`%v`, `kind-b/probe`=`%v`\n\n",
		r.TargetedRevocation.ControlSiblingAllowed, r.TargetedRevocation.KindBProbeAllowed)

	if s := r.CompatibilityStop; s != nil {
		fmt.Fprintf(&b, "## Compatible Stop and Return to Serving\n\n")
		fmt.Fprintf(&b, "- Compatible mode ran the same Kaname build (`%s`) on schema `%d`. The schema remained unchanged on return (`%v`).\n",
			s.BinarySHA256, s.SchemaVersion, s.SameSchemaAfterReturn)
		fmt.Fprintf(&b, "- Stopped mode: registration HTTP `%d` through IdentityProvider and `%d` through Account, no new registrations (`%v`), RFC 8693 HTTP `%d` in kind-a and `%d` in kind-b.\n",
			s.NativeRegistrationStatus, s.CompatRegistrationStatus, s.StoppedRegistrationsAbsent, s.KindAGrantStatus, s.KindBGrantStatus)
		fmt.Fprintf(&b, "- Previously issued tokens: kind-a HTTP `%d` before revoke and `%d` after return. Independent kind-b token HTTP `%d` after revoke and `%d` after return.\n",
			s.KindATokenInStoppedMode, s.KindATokenAfterReturn, s.KindBTokenAfterRevoke, s.KindBTokenAfterReturn)
		fmt.Fprintf(&b, "- Registration resumed (`%v`). Revocation audit `%s` and invalidation `%s` retained with verified delivery (`%v`).\n\n",
			s.RegistrationResumed, s.RevokeAuditEventID, s.RevokeInvalidationEventID, s.RevokeAuditRetainedDelivered)
	}

	fmt.Fprintf(&b, "## Decoupled E05 SIEM Delivery & Secret Hygiene\n\n")
	fmt.Fprintf(&b, "- Delivered unique events: `%d` (WAL rows=`%d`, computed logical duplicates=`%d`, Account A=`%d`, Account B=`%d`, injected 503 retries=`%d`)\n",
		r.SIEMDelivery.UniqueEventsDelivered, r.SIEMDelivery.WALRowsPersisted, r.SIEMDelivery.LogicalDuplicates,
		r.SIEMDelivery.AccountAEventCount, r.SIEMDelivery.AccountBEventCount, r.SIEMDelivery.Injected503Count)
	fmt.Fprintf(&b, "- Authoritative PostgreSQL `audit_outbox_sink_deliveries` (`siem`): total=`%d`, sent=`%d`, pending=`%d`, invalid_receipt_errors=`%d`, verified_event_ids=`%d`, verified_durable_receipts=`%d`\n",
		r.SIEMDelivery.PGOutboxTotal, r.SIEMDelivery.PGSIEMSent, r.SIEMDelivery.PGSIEMPending,
		r.SIEMDelivery.PGInvalidReceiptErrors, r.SIEMDelivery.PGVerifiedEventIDs, r.SIEMDelivery.PGVerifiedDurableFields)
	fmt.Fprintf(&b, "- Secret matches in SIEM payloads: `%d`; in reports: `%d`\n",
		r.SIEMDelivery.RawSecretMatches, r.ReportSecretMatches)
	return b.String()
}
