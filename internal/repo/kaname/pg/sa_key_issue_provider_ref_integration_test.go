// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// TestEnrolledSAKeyIssueProviderRefReplacementAndSADisableTrigger verifies on an
// enrolled database with active authority_sa_key_insert guards that:
//  1. Enrolled SAKey.Issue writes explicit non-null trust_format ('INLINE' and 'PROVIDER_REF').
//  2. Enrolled PROVIDER_REF issuance enforces full Grant checks (rejecting an actor without foreign Grant).
//  3. Direct runtime INSERT into service_account_oauth_clients with PROVIDER_REF is refused (42501).
//  4. Atomic replaces_key_id replacement works through the enrolled writer, removes the old binding,
//     preserves the quota slot, and emits FEDERATION_BINDING_REVOKED.
//  5. Disabling a ServiceAccount emits FEDERATION_SA_DISABLED atomically via DB trigger.
func TestEnrolledSAKeyIssueProviderRefReplacementAndSADisableTrigger(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "sa-pref-editor")
	foreign := seedMemberUser(t, r.ctx, r.admin, r.b, "sa-pref-foreign")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
		[]string{editor, foreign})
	require.NoError(t, err)

	exposed := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-pref-exposed")
	plain := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-pref-plain")
	receiptTarget := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-pref-receipt")
	expiryTarget := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-pref-expiry")

	method := groupLifecycleBinding(t, r, r.a, editor, "sa_pref_method", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"},
	})
	grant := groupLifecycleBinding(t, r, r.b, foreign, "sa_pref_registry_get", domain.Rule{
		Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
	})
	var roleID domain.RoleID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, grant).Scan(&roleID))
	tx, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	binding, err := bindingset.Insert(r.ctx, tx.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: roleID,
		SubjectType: domain.SubjectTypeServiceAccount, SubjectID: domain.SubjectID(exposed.ID),
		ResourceType: "account", ResourceID: r.b, Scope: domain.ScopeAccount,
		Target: domain.AccessTarget{AllInScope: true}, Status: domain.AccessBindingStatusActive,
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	for _, id := range []domain.AccessBindingID{method, grant, binding.ID} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, id))
	}

	// Register an R4 external issuer and policy in account r.a.
	wfRepo := kanamepg.NewWorkloadFederationRepo(r.admin)
	issuer, policy, err := wfRepo.CreateIssuerWithPolicy(r.ctx,
		workloadfed.ExternalIssuer{
			ID:                "wip_enrolled_k8s_01",
			AccountID:         r.a,
			Name:              "enrolled-k8s",
			Issuer:            "https://k8s-enrolled.example.test",
			Profile:           workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.example.test/r4/enrolled-k8s",
		},
		workloadfed.IssuerPolicy{
			TrustMode:                workloadfed.TrustModePinned,
			SourceConfig:             map[string]any{"source": "pinned"},
			AllowedAlgorithms:        []string{"ES256"},
			MaxJWTLifetimeSeconds:    3600,
			MaxAccessTokenTTLSeconds: 300,
		},
		editor,
	)
	require.NoError(t, err)

	// Enroll authority_sa_key_issue_install_v1 (physical guards active).
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	bootstrapPEM := saKeyIssuePublicPEM(t)
	digest := sha256.Sum256([]byte(bootstrapPEM))
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,$3)`,
		r.role, seatName, hex.EncodeToString(digest[:]))
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)

	// Direct runtime INSERT with trust_format='PROVIDER_REF' MUST be blocked (42501).
	_, err = r.runtime.Exec(r.ctx, `
INSERT INTO kaname.service_account_oauth_clients(id, sva_id, created_by_user_id, credential_kind, trust_format, declared_audiences)
VALUES ($1, $2, $3, 'FEDERATED', 'PROVIDER_REF', ARRAY['https://api.example.test'])`,
		ids.NewID(domain.PrefixSAOAuthClient), plain.ID, editor)
	requireAccessDefinitionSQLState(t, err, "42501")

	// Move to full contract and build enrolled SAKeyIssueWriter.
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
	full, contract := fullContractActivate(t, r)
	roleWriters := groupCreationRoleWriters(t, r, full, seat)
	writer, err := kanamepg.NewEnrolledSAKeyIssueWriter(r.ctx, roleWriters, 0, "")
	if err != nil {
		logSAKeyIssueReadiness(t, r, seatName)
	}
	require.NoError(t, err)

	ctx := contract.Context(r.ctx)
	ops := operations.NewRepo(r.runtime, "kaname")
	saRepo := kanamepg.NewSAOAuthClientRepo(r.runtime)
	runtimeWF := kanamepg.NewWorkloadFederationRepo(r.runtime)
	issueUC := sakeys.NewIssueSAKeyUseCase(saRepo, kanamepg.NewPoolTxBeginner(r.runtime), ops).
		WithOwnIssuance().
		WithWorkloadFederation(runtimeWF)
	handler := sakeys.NewHandler(issueUC, nil, nil)
	handler.RequireIssueWriter(writer)

	prefRef := &iamv1.FederatedReference{
		ProviderId:    issuer.ID,
		PolicyVersion: policy.Version,
		PolicyDigest:  policy.Digest,
		Subject:       "system:serviceaccount:prod:worker",
		Constraints: &iamv1.FederatedReference_Kubernetes{
			Kubernetes: &iamv1.KubernetesConstraints{
				Namespace:          "prod",
				ServiceAccountName: "worker",
			},
		},
	}

	// 0. Before the first confirmed keyset snapshot (issuer in PENDING_KEYS,
	// active_generation = 0), enrolled SAKey.Issue MUST fail with FAILED_PRECONDITION
	// and write zero rows (FR-IAM-22, kaname#1256 finding 1).
	pendingOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(plain.ID),
		Name:               "pref-before-keys",
		TtlSeconds:         300,
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.example.test"},
		FederatedReference: prefRef,
	})
	require.NoError(t, err)
	pendingDone := awaitOperation(t, ctx, ops, pendingOp.GetId())
	require.NotNil(t, pendingDone.Error)
	require.Equal(t, int32(codes.FailedPrecondition), pendingDone.Error.Code, pendingDone.Error.Message)

	var preKeyCount int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.federated_subject_bindings WHERE provider_id=$1`, issuer.ID).Scan(&preKeyCount))
	require.Zero(t, preKeyCount, "unready policy issuance must write zero bindings")

	// Publish confirmed keyset snapshot gen 1 -> transitions issuer PENDING_KEYS -> ACTIVE.
	ecKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub1DER, err := x509.MarshalPKIXPublicKey(&ecKey1.PublicKey)
	require.NoError(t, err)
	pub1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub1DER}))
	snap1, err := wfRepo.PublishKeysetSnapshot(r.ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      policy.Version,
		ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{
			ID:           "wik_enrolled_k1",
			KID:          "k1",
			Algorithm:    "ES256",
			PublicKeyPEM: pub1PEM,
		}},
		FreshnessWindow: time.Hour,
		Actor:           editor,
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), snap1.Generation)

	// 1. Unauthorized actor (missing foreign Grant on exposed SA) MUST be denied for PROVIDER_REF.
	deniedOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(exposed.ID),
		Name:               "pref-denied",
		TtlSeconds:         300,
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.example.test"},
		FederatedReference: prefRef,
	})
	require.NoError(t, err)
	deniedDone := awaitOperation(t, ctx, ops, deniedOp.GetId())
	require.NotNil(t, deniedDone.Error)
	require.Equal(t, int32(codes.PermissionDenied), deniedDone.Error.Code, deniedDone.Error.Message)

	// 2. Authorized actor issues PROVIDER_REF through the enrolled writer once ACTIVE + gen >= 1.
	okOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(plain.ID),
		Name:               "pref-v1",
		TtlSeconds:         300,
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.example.test"},
		FederatedReference: prefRef,
	})
	require.NoError(t, err)
	okDone := awaitOperation(t, ctx, ops, okOp.GetId())
	require.Nil(t, okDone.Error)
	meta1 := new(iamv1.IssueSAKeyMetadata)
	require.NoError(t, okDone.Metadata.UnmarshalTo(meta1))
	key1ID := meta1.GetKeyId()
	require.NotEmpty(t, key1ID)

	var trustFormat string
	var bindingCount, auditCount int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT trust_format FROM kaname.service_account_oauth_clients WHERE id=$1),
		(SELECT count(*) FROM kaname.federated_subject_bindings WHERE credential_id=$1 AND provider_id=$2),
		(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.sa_key.issued' AND event_payload->>'key_id'=$1 AND event_payload->>'trust_format'='PROVIDER_REF')`,
		key1ID, issuer.ID).Scan(&trustFormat, &bindingCount, &auditCount))
	require.Equal(t, "PROVIDER_REF", trustFormat)
	require.Equal(t, 1, bindingCount)
	require.Equal(t, 1, auditCount)

	// 2b. Prepare policy v2 WITHOUT a confirmed snapshot (active_generation = 0):
	// replaces_key_id targeting unready v2 MUST fail FAILED_PRECONDITION and preserve key1ID intact.
	var currentETag string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT etag FROM kaname.external_issuers WHERE id=$1`, issuer.ID).Scan(&currentETag))
	_, policyV2, err := wfRepo.PreparePolicyWithETag(r.ctx, workloadfed.IssuerPolicy{
		ProviderID:               issuer.ID,
		AccountID:                r.a,
		TrustMode:                workloadfed.TrustModeManagedPush,
		SourceConfig:             map[string]any{"controller_subject": "spiffe://k8s-enrolled/controller"},
		AllowedAlgorithms:        []string{"ES256"},
		MaxJWTLifetimeSeconds:    1800,
		MaxAccessTokenTTLSeconds: 300,
	}, currentETag, nil, editor)
	require.NoError(t, err)
	require.Equal(t, int64(2), policyV2.Version)
	require.Equal(t, int64(0), policyV2.ActiveGeneration)

	prefRefV2 := &iamv1.FederatedReference{
		ProviderId:    issuer.ID,
		PolicyVersion: policyV2.Version,
		PolicyDigest:  policyV2.Digest,
		Subject:       "system:serviceaccount:prod:worker",
		Constraints: &iamv1.FederatedReference_Kubernetes{
			Kubernetes: &iamv1.KubernetesConstraints{
				Namespace:          "prod",
				ServiceAccountName: "worker",
			},
		},
	}
	failRepOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(plain.ID),
		Name:               "pref-v2-unready",
		TtlSeconds:         300,
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.example.test"},
		FederatedReference: prefRefV2,
		ReplacesKeyId:      key1ID,
	})
	require.NoError(t, err)
	failRepDone := awaitOperation(t, ctx, ops, failRepOp.GetId())
	require.NotNil(t, failRepDone.Error)
	require.Equal(t, int32(codes.FailedPrecondition), failRepDone.Error.Code, failRepDone.Error.Message)

	// Existing v1 binding MUST still be intact and active after failed replacement!
	var intactPolicyVer int64
	var intactRevoked int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT policy_version FROM kaname.federated_subject_bindings WHERE credential_id=$1),
		(SELECT count(*) FROM kaname.federation_invalidation_events WHERE kind='FEDERATION_BINDING_REVOKED' AND object_id=$1)`,
		key1ID).Scan(&intactPolicyVer, &intactRevoked))
	require.Equal(t, int64(1), intactPolicyVer, "failed replace must keep existing binding on v1")
	require.Zero(t, intactRevoked, "failed replace must not revoke existing binding")

	// Publish confirmed keyset snapshot gen 1 for policy v2 -> replacement MUST now succeed!
	ecKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub2DER, err := x509.MarshalPKIXPublicKey(&ecKey2.PublicKey)
	require.NoError(t, err)
	pub2PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub2DER}))
	snap2, err := wfRepo.PublishKeysetSnapshot(r.ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      policyV2.Version,
		ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{
			ID:           "wik_enrolled_k2",
			KID:          "k2",
			Algorithm:    "ES256",
			PublicKeyPEM: pub2PEM,
		}},
		FreshnessWindow: time.Hour,
		Actor:           editor,
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), snap2.Generation)

	// 3. Atomic replaces_key_id replacement through the enrolled writer onto confirmed v2.
	repOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId:   string(plain.ID),
		Name:               "pref-v2",
		TtlSeconds:         300,
		CredentialKind:     iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience:           []string{"https://api.example.test"},
		FederatedReference: prefRefV2,
		ReplacesKeyId:      key1ID,
	})
	require.NoError(t, err)
	repDone := awaitOperation(t, ctx, ops, repOp.GetId())
	require.Nil(t, repDone.Error)
	meta2 := new(iamv1.IssueSAKeyMetadata)
	require.NoError(t, repDone.Metadata.UnmarshalTo(meta2))
	key2ID := meta2.GetKeyId()
	require.NotEmpty(t, key2ID)
	require.NotEqual(t, key1ID, key2ID)

	var oldCount, newCount, revokedEvts int
	var newPolicyVer int64
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$1),
		(SELECT count(*) FROM kaname.federated_subject_bindings WHERE credential_id=$2),
		(SELECT policy_version FROM kaname.federated_subject_bindings WHERE credential_id=$2),
		(SELECT count(*) FROM kaname.federation_invalidation_events WHERE kind='FEDERATION_BINDING_REVOKED' AND object_id=$1)`,
		key1ID, key2ID).Scan(&oldCount, &newCount, &newPolicyVer, &revokedEvts))
	require.Equal(t, 0, oldCount, "replaced credential must be deleted atomically")
	require.Equal(t, 1, newCount, "replacement binding must exist")
	require.Equal(t, int64(2), newPolicyVer, "replacement binding must target confirmed policy v2")
	require.Equal(t, 1, revokedEvts, "replacement must emit FEDERATION_BINDING_REVOKED for old key")

	// 4. Verify INLINE key issued via enrolled writer also has explicit non-null trust_format='INLINE'.
	inlineOp, err := handler.Issue(declarerCtx(ctx, editor), &iamv1.IssueSAKeyRequest{
		ServiceAccountId: string(plain.ID),
		Name:             "inline-keypair",
		TtlSeconds:       120,
		CredentialKind:   iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR,
	})
	require.NoError(t, err)
	inlineDone := awaitOperation(t, ctx, ops, inlineOp.GetId())
	require.Nil(t, inlineDone.Error)
	meta3 := new(iamv1.IssueSAKeyMetadata)
	require.NoError(t, inlineDone.Metadata.UnmarshalTo(meta3))
	var inlineFormat string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT trust_format FROM kaname.service_account_oauth_clients WHERE id=$1`, meta3.GetKeyId()).Scan(&inlineFormat))
	require.Equal(t, "INLINE", inlineFormat)

	newWriter := func(t *testing.T, pool *pgxpool.Pool) *kanamepg.SAKeyIssueWriter {
		t.Helper()
		roles := groupCreationRoleWriters(t, r, full, pool)
		writer, err := kanamepg.NewEnrolledSAKeyIssueWriter(ctx, roles, 0, "")
		require.NoError(t, err)
		return writer
	}
	t.Run("mixed-version-replacement", func(t *testing.T) {
		testProtectedProviderRefReplacementOrder(t, ctx, r, seat, newWriter, editor, plain.ID, issuer, policyV2)
	})
	t.Run("provider-ref-expiry-after-quota-wait", func(t *testing.T) {
		testProtectedProviderRefExpiryAfterQuotaWait(t, ctx, r, seat, newWriter, editor, expiryTarget.ID)
	})
	t.Run("provider-ref-commit-receipt", func(t *testing.T) {
		ref := &iamv1.FederatedReference{
			ProviderId: issuer.ID, PolicyVersion: policyV2.Version, PolicyDigest: policyV2.Digest,
			Subject: "system:serviceaccount:testing:receipt-worker",
			Constraints: &iamv1.FederatedReference_Kubernetes{
				Kubernetes: &iamv1.KubernetesConstraints{Namespace: "testing", ServiceAccountName: "receipt-worker"},
			},
		}
		testProviderRefIssueCommitReceipt(t, ctx, r, seat, func(executor *pgxpool.Pool) *kanamepg.SAKeyIssueWriter {
			return newWriter(t, executor)
		}, editor, string(receiptTarget.ID), ref)
	})
	t.Run("provider-ref-expiry-after-siem-wait", func(t *testing.T) {
		testProtectedProviderRefExpiryAfterAuditWait(t, ctx, r, seat, newWriter, editor, expiryTarget.ID, issuer, policyV2)
	})
}

// TestIntegration_ServiceAccountDisableTriggerEmitsFederationInvalidation proves
// that disabling a ServiceAccount through the standard ServiceAccountsW().SetEnabled
// repository method atomically records FEDERATION_SA_DISABLED via DB trigger.
func TestIntegration_ServiceAccountDisableTriggerEmitsFederationInvalidation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()
	repo := kanamepg.New(pool, nil)
	ownerID := mustSeedUser(t, ctx, pool, "satrig")
	acc := seedAccount(t, ctx, repo, "acc-satrig", ownerID)
	saID := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-trigger-disable", true)

	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	out, err := w.ServiceAccountsW().SetEnabled(ctx, saID, false)
	require.NoError(t, err)
	require.False(t, out.Enabled)
	require.NoError(t, w.Commit(ctx))

	var count int
	var rev int64
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*), COALESCE(MAX(object_revision), 0)
  FROM kaname.federation_invalidation_events
 WHERE kind = 'FEDERATION_SA_DISABLED' AND account_id = $1 AND object_id = $2`,
		string(acc.ID), string(saID)).Scan(&count, &rev))
	require.Equal(t, 1, count, "disabling SA must emit FEDERATION_SA_DISABLED automatically")
	require.Equal(t, int64(1), rev)

	// Idempotent second disable (false -> false) MUST NOT emit a duplicate event.
	w2, err := repo.Writer(ctx)
	require.NoError(t, err)
	_, err = w2.ServiceAccountsW().SetEnabled(ctx, saID, false)
	require.NoError(t, err)
	require.NoError(t, w2.Commit(ctx))
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FROM kaname.federation_invalidation_events
 WHERE kind = 'FEDERATION_SA_DISABLED' AND account_id = $1 AND object_id = $2`,
		string(acc.ID), string(saID)).Scan(&count))
	require.Equal(t, 1, count, "idempotent false->false update must not duplicate FEDERATION_SA_DISABLED")
}
