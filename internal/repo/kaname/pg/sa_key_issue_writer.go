// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SAKeyIssueWriter uses the independently enrolled writer LOGIN for a
// signed bundle. Neither the application LOGIN nor a presented credential
// receives its SQL commands.
type SAKeyIssueWriter struct {
	login    *RolePolicyWriters
	revision int64
	digest   string
}

func NewEnrolledSAKeyIssueWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*SAKeyIssueWriter, error) {
	if role == nil || role.policy == nil || role.ValidateFor(role.shared, role.policy.bundle) != nil ||
		!role.shared.fullContract.profile.MatchesPublication(revision, digest) ||
		!role.policy.repo.fullContract.profile.MatchesPublication(revision, digest) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return verifySAKeyIssueWriter(ctx, role, revision, digest)
}

func NewStagedSAKeyIssueWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*SAKeyIssueWriter, error) {
	if primary == nil || primary.master == nil || seat == nil || seat.master == nil || seat.master == primary.master || seat.slave != nil ||
		primary.fullContract != nil || seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := primary.ValidateStagedWriterContract(ctx); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	login := &RolePolicyWriters{shared: primary, policy: policy}
	if err := primary.master.QueryRow(ctx, `SELECT oid, rolname::text FROM pg_catalog.pg_roles
		WHERE rolname=session_user AND current_user=session_user`).Scan(&login.runtimeOID, &login.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return verifySAKeyIssueWriter(ctx, login, 0, "")
}

// SAKeyIssueAdmissionActive observes the actual physical guards. They must be
// consistently inactive or enabled before startup can choose the writer.
func (r *Repository) SAKeyIssueAdmissionActive(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var active bool
	err := pgx.BeginTxFunc(ctx, r.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var valid bool
		err := tx.QueryRow(ctx, `SELECT coalesce(bool_and(tgenabled='A'),false),
			count(*)=4 AND (bool_and(tgenabled='A') OR bool_and(tgenabled='D'))
			FROM pg_catalog.pg_trigger
			WHERE (tgrelid,tgname) IN (
			  ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_insert'),
			  ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_trust'),
			  ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_no_truncate'),
			  ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_no_truncate'))`).Scan(&active, &valid)
		if err != nil {
			return err
		}
		if !valid {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	return active, err
}

func verifySAKeyIssueWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*SAKeyIssueWriter, error) {
	err := pgx.BeginTxFunc(ctx, role.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return verifySAKeyIssueAdmission(ctx, tx, role.runtimeOID, role.runtimeName, role.policy.bundle, revision, digest)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &SAKeyIssueWriter{login: role, revision: revision, digest: digest}, nil
}

func verifySAKeyIssueAdmission(ctx context.Context, tx pgx.Tx, runtimeOID uint32, runtimeName string, bundle *granteffect.Bundle, revision int64, digest string) error {
	if err := requireCredentialWriterProof(ctx, tx, saKeyIssueReadinessSQL); err != nil {
		return fmt.Errorf("SA key readiness command is not confirmed: %w", err)
	}
	id := bundle.Identity()
	const query = `SELECT kaname.authority_sa_key_issue_ready_v1($1::oid,$2,$3,$4,$5,$6,$7)`
	if err := requireCredentialWriterProof(ctx, tx, query, runtimeOID, runtimeName,
		id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest); err != nil {
		return fmt.Errorf("SA key enrollment or physical guards are not confirmed: %w", err)
	}
	return nil
}

type saKeyIssueTrust struct {
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	Pattern      string `json:"pattern"`
	PublicKeyPEM string `json:"public_key_pem"`
	KeyAlgorithm string `json:"key_algorithm"`
}

func (p *SAKeyIssueWriter) IssueSAKey(ctx context.Context, actor domain.Subject, row domain.ServiceAccountOAuthClient) (domain.ServiceAccountOAuthClient, error) {
	var zero domain.ServiceAccountOAuthClient
	if p == nil || p.login == nil || p.login.policy == nil || row.ID.Validate() != nil || !nativeQuestionToken(string(row.SvaID)) {
		return zero, iamerr.ErrUnavailable
	}
	if actor != grantpolicy.Actor(ctx) || actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return zero, iamerr.ErrPermissionDenied
	}
	policy := p.login.policy
	pin, pinned := authzsnapshot.FromContext(ctx)
	if (p.revision > 0) != pinned || (pinned && (pin.Revision != p.revision || pin.Digest != p.digest || pin.CatalogID != policy.bundle.Identity().CatalogID)) {
		return zero, errors.Join(iamerr.ErrUnavailable, kaname.ErrSourceUnconfirmed)
	}
	image, trust, err := encodeSAKeyIssue(row)
	if err != nil {
		return zero, err
	}
	audit := newAuditEventID()
	var persisted domain.ServiceAccountOAuthClient
	err = executePreparedAttempts(ctx, func(attempt context.Context) (*preparedSAKeyIssue, error) {
		return p.open(attempt, actor, row.SvaID, image, trust, audit, nil)
	}, func(attempt context.Context, prepared *preparedSAKeyIssue) error {
		var applyErr error
		persisted, applyErr = prepared.apply(attempt, policy.bundle)
		if applyErr != nil {
			return applyErr
		}
		return shared.RecordIssue(attempt, prepared.tx, persisted)
	})
	if err != nil {
		return zero, saKeyIssueError(err, row)
	}
	return persisted, nil
}

// ProviderRefBindingSpec aliases workloadfed.ProviderRefBindingSpec for callers
// using the enrolled SAKeyIssueWriter directly (ADR-0005).
type ProviderRefBindingSpec = workloadfed.ProviderRefBindingSpec

// IssueProviderRefSAKey issues a FEDERATED PROVIDER_REF credential and its
// federated_subject_bindings row (plus optional atomic replaces_key_id
// replacement) through the enrolled protected SQL writer under full Grant
// policy verification.
func (p *SAKeyIssueWriter) IssueProviderRefSAKey(
	ctx context.Context,
	actor domain.Subject,
	row domain.ServiceAccountOAuthClient,
	spec ProviderRefBindingSpec,
) (domain.ServiceAccountOAuthClient, error) {
	var zero domain.ServiceAccountOAuthClient
	if p == nil || p.login == nil || p.login.policy == nil || row.ID.Validate() != nil || !nativeQuestionToken(string(row.SvaID)) {
		return zero, iamerr.ErrUnavailable
	}
	if actor != grantpolicy.Actor(ctx) || actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return zero, iamerr.ErrPermissionDenied
	}
	policy := p.login.policy
	pin, pinned := authzsnapshot.FromContext(ctx)
	if (p.revision > 0) != pinned || (pinned && (pin.Revision != p.revision || pin.Digest != p.digest || pin.CatalogID != policy.bundle.Identity().CatalogID)) {
		return zero, errors.Join(iamerr.ErrUnavailable, kaname.ErrSourceUnconfirmed)
	}
	if spec.ProviderID == "" || spec.PolicyVersion < 1 || spec.PolicyDigest == "" || spec.Subject == "" {
		return zero, workloadfed.ErrInvalidArgument
	}
	// Validate purpose == WORKLOAD and profile constraints against the target
	// provider before entering the protected write transaction (ADR-0008).
	if p.login.shared != nil && p.login.shared.master != nil {
		var purposeStr, profileStr string
		err := p.login.shared.master.QueryRow(ctx, `
SELECT purpose, COALESCE(profile, '') FROM kaname.external_issuers WHERE id = $1`, spec.ProviderID).Scan(&purposeStr, &profileStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return zero, wrapPgErr(err, "ExternalIssuer", spec.ProviderID)
		}
		if workloadfed.Purpose(purposeStr) != workloadfed.PurposeWorkload {
			return zero, workloadfed.ErrPurposeMismatch
		}
		if err := spec.Constraints.ValidateForProfile(workloadfed.Profile(profileStr)); err != nil {
			return zero, err
		}
	}
	image, trust, err := encodeProviderRefSAKeyIssue(row, spec)
	if err != nil {
		return zero, err
	}
	audit := newAuditEventID()
	var persisted domain.ServiceAccountOAuthClient
	var pending *providerRefReplacementConflict
	var retryDeadline *time.Time
	err = executePreparedAttempts(ctx, func(attempt context.Context) (*preparedSAKeyIssue, error) {
		// Only the bounded executor may start another attempt. By then the
		// failed transaction has rolled back and returned its connection.
		if pending != nil {
			if err := p.waitProviderRefReplacement(attempt, pending, row.SvaID, spec); err != nil {
				return nil, err
			}
			retryDeadline = spec.NotAfter
			pending = nil
		}
		prepared, err := p.open(attempt, actor, row.SvaID, image, trust, audit, retryDeadline)
		pending, _ = err.(*providerRefReplacementConflict)
		return prepared, err
	}, func(attempt context.Context, prepared *preparedSAKeyIssue) error {
		var applyErr error
		persisted, applyErr = prepared.apply(attempt, policy.bundle)
		if applyErr != nil {
			return applyErr
		}
		return shared.RecordIssue(attempt, prepared.tx, persisted)
	})
	if err != nil {
		return zero, saKeyIssueError(err, row)
	}
	return persisted, nil
}

const (
	providerRefReplacementCredentialBusy = "sa_key_provider_ref_replacement_credential_busy"
	providerRefReplacementBindingBusy    = "sa_key_provider_ref_replacement_busy"
)

// Only prewait can mark a contention that is safe to wait on after rollback.
type providerRefReplacementConflict struct{ *pgconn.PgError }

func (e *providerRefReplacementConflict) Unwrap() error { return e.PgError }

func (p *SAKeyIssueWriter) waitProviderRefReplacement(
	ctx context.Context, busy *providerRefReplacementConflict, target domain.ServiceAccountID, spec ProviderRefBindingSpec,
) error {
	// The execution LOGIN has already returned its connection. Wait through
	// the runtime LOGIN in one implicit transaction, then discard its result.
	// This takes no other row locks and the next attempt prepares from scratch.
	if busy.ConstraintName == providerRefReplacementCredentialBusy {
		_, err := p.login.shared.master.Exec(ctx, `
SELECT 1 FROM ONLY kaname.service_account_oauth_clients
 WHERE id=$1 AND sva_id=$2 AND credential_kind='FEDERATED' AND trust_format='PROVIDER_REF'
   FOR UPDATE`, spec.ReplacesKeyID, target)
		return wrapPgErr(err, "SAOAuthClient", string(spec.ReplacesKeyID))
	}
	_, err := p.login.shared.master.Exec(ctx, `
SELECT 1 FROM ONLY kaname.federated_subject_bindings
 WHERE credential_id=$1 AND sva_id=$2 AND provider_id=$3 AND subject=$4
   FOR UPDATE`, spec.ReplacesKeyID, target, spec.ProviderID, spec.Subject)
	return wrapPgErr(err, "FederatedSubjectBinding", string(spec.ReplacesKeyID))
}

func encodeProviderRefSAKeyIssue(row domain.ServiceAccountOAuthClient, spec ProviderRefBindingSpec) ([]byte, []byte, error) {
	if row.CredentialKind != domain.CredentialKindFederated || len(row.TrustedSubjects) != 0 ||
		len(row.DeclaredAudiences) == 0 || row.LastUsedAt != nil ||
		row.PublicKeyPEM != "" || row.KeyAlgorithm != "" || len(row.SecretHash) != 0 {
		return nil, nil, workloadfed.ErrInvalidArgument
	}
	labels, err := marshalLabels(row.Labels)
	if err != nil {
		return nil, nil, err
	}
	constraintsRaw, err := json.Marshal(spec.Constraints)
	if err != nil {
		return nil, nil, err
	}
	trustObj := map[string]any{
		"provider_id":         spec.ProviderID,
		"policy_version":      spec.PolicyVersion,
		"policy_digest":       spec.PolicyDigest,
		"subject":             spec.Subject,
		"profile_constraints": json.RawMessage(constraintsRaw),
		"subject_hash":        workloadfed.HashSubject(spec.ProviderID, spec.Subject),
	}
	if spec.NotAfter != nil {
		trustObj["not_after"] = spec.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	if spec.ReplacesKeyID != "" {
		trustObj["replaces_key_id"] = string(spec.ReplacesKeyID)
	}
	trustJSON, err := json.Marshal(trustObj)
	if err != nil {
		return nil, nil, err
	}
	image, err := json.Marshal(map[string]any{
		"id": row.ID, "sva_id": row.SvaID, "description": row.Description,
		"created_by_user_id": row.CreatedByUserID, "expires_at": row.ExpiresAt,
		"public_key_pem": "", "key_algorithm": "",
		"trusted_subjects": json.RawMessage(`[]`), "name": row.Name, "labels": json.RawMessage(labels),
		"declared_audiences": declaredAudiencesParam(row.DeclaredAudiences),
		"credential_kind":    row.CredentialKind, "trust_format": "PROVIDER_REF", "secret_hash": "\\x",
	})
	return image, trustJSON, err
}

func encodeSAKeyIssue(row domain.ServiceAccountOAuthClient) ([]byte, []byte, error) {
	if domain.ValidateTrustedSubjectCount(len(row.TrustedSubjects)) != nil {
		return nil, nil, iamerr.ErrInvalidArg
	}
	trust := make([]saKeyIssueTrust, 0, len(row.TrustedSubjects))
	for _, ts := range row.TrustedSubjects {
		subject, ok := ts.LiteralSubject()
		if !ok || ts.Validate() != nil {
			return nil, nil, iamerr.ErrInvalidArg
		}
		trust = append(trust, saKeyIssueTrust{ts.Issuer, subject, ts.SubjectPattern, ts.PublicKeyPEM, ts.KeyAlgorithm})
	}
	if (row.CredentialKind == domain.CredentialKindFederated) != (len(trust) != 0) || row.LastUsedAt != nil {
		return nil, nil, iamerr.ErrInvalidArg
	}
	trustJSON, err := json.Marshal(trust)
	if err != nil {
		return nil, nil, err
	}
	subjects, err := marshalTrustedSubjects(row.TrustedSubjects)
	if err != nil {
		return nil, nil, err
	}
	labels, err := marshalLabels(row.Labels)
	if err != nil {
		return nil, nil, err
	}
	// PostgreSQL's bytea input encodes only the digest. Neither the cleartext
	// client secret nor the private component enters the database command.
	image, err := json.Marshal(map[string]any{
		"id": row.ID, "sva_id": row.SvaID, "description": row.Description,
		"created_by_user_id": row.CreatedByUserID, "expires_at": row.ExpiresAt,
		"public_key_pem": row.PublicKeyPEM, "key_algorithm": row.KeyAlgorithm,
		"trusted_subjects": json.RawMessage(subjects), "name": row.Name, "labels": json.RawMessage(labels),
		"declared_audiences": declaredAudiencesParam(row.DeclaredAudiences),
		"credential_kind":    row.CredentialKind, "trust_format": "INLINE", "secret_hash": "\\x" + hex.EncodeToString(row.SecretHash),
	})
	return image, trustJSON, err
}

type preparedSAKeyIssue struct {
	*authorityWriteTx
	conn    *pgxpool.Conn
	plan    *policyPlan
	restore *serviceAccountRestoreSnapshot
	cluster *serviceAccountStateClusterGrant
	actor   domain.Subject
	target  domain.ServiceAccountID
}

func (p *preparedSAKeyIssue) Commit(ctx context.Context) error {
	if err := p.authorityWriteTx.Commit(ctx); err != nil {
		return err // The caller still owns rollback and release.
	}
	p.conn.Release()
	return nil
}

func (p *preparedSAKeyIssue) Rollback(ctx context.Context) error {
	defer p.conn.Release()
	return p.authorityWriteTx.Rollback(ctx)
}

func (p *SAKeyIssueWriter) open(ctx context.Context, actor domain.Subject, target domain.ServiceAccountID,
	image, trust []byte, audit string, retryDeadline *time.Time) (prepared *preparedSAKeyIssue, err error) {
	policy := p.login.policy
	conn, err := policy.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if prepared == nil {
			conn.Release()
		}
	}()
	if preparedPolicyPopulationRetry(ctx) {
		if err := awaitSnapshotWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	plan, restore, cluster, err := stageSAKeyIssue(ctx, policy, snapshot, actor, target)
	if err = shared.RollbackOperationAttempt(ctx, snapshot, err); err != nil {
		return nil, err
	}
	intent := plan.intent(policy.bundle)
	if err = validateAuthorityIntent(intent); err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() {
		if prepared == nil {
			err = shared.RollbackOperationAttempt(ctx, tx, err)
		}
	}()
	w, err := p.enter(ctx, tx, intent, plan, target)
	if err != nil {
		return nil, err
	}
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return nil, err
	}
	if retryDeadline != nil {
		// The first prewait accepted this absolute deadline. The SQL input
		// check compares it with the new transaction start on retry. Report
		// expiration during contention separately from invalid initial input.
		var expired bool
		if err := w.tx.QueryRow(ctx, `SELECT transaction_timestamp() >= $1::timestamptz`, *retryDeadline).Scan(&expired); err != nil {
			return nil, err
		}
		if expired {
			return nil, workloadfed.ErrChainInactive
		}
	}
	id := policy.bundle.Identity()
	_, err = w.tx.Exec(ctx, `SELECT kaname.authority_sa_key_issue_prewait_v1($1::jsonb,$2::jsonb,$3,$4,$5,$6::oid,$7,$8,$9,$10,$11,$12)`,
		image, trust, string(actor.Type), string(actor.ID), audit, p.login.runtimeOID, p.login.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, p.revision, p.digest)
	if err != nil {
		if pgErr, ok := err.(*pgconn.PgError); ok && pgErr.Code == "40001" &&
			(pgErr.ConstraintName == providerRefReplacementCredentialBusy || pgErr.ConstraintName == providerRefReplacementBindingBusy) {
			return nil, &providerRefReplacementConflict{pgErr}
		}
		return nil, err
	}
	if err = chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
		return nil, err
	}
	current, err := readServiceAccountStateClusterGrant(ctx, tx, string(target))
	if err != nil {
		return nil, err
	}
	if string(current.row) != string(cluster.row) {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	if err = restore.recheck(ctx, w, policy.bundle, plan.nativeBudget); err != nil {
		return nil, err
	}
	if err = restore.captureProjections(ctx, newSemanticAuthorityWriter(w, policy.bundle)); err != nil {
		return nil, err
	}
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return nil, err
	}
	// The issuer holds the service account and its policy sources. Check
	// the owner after the final wait, before any key or trust row is written.
	if err = chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
		return nil, err
	}
	var account domain.AccountID
	if err = tx.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.service_accounts WHERE id=$1`, target).Scan(&account); err != nil {
		return nil, err
	}
	if err = w.requireActiveEffect(ctx, account, plan.nativeBudget); err != nil {
		return nil, err
	}
	return &preparedSAKeyIssue{
		authorityWriteTx: w, conn: conn, plan: plan, restore: restore, cluster: cluster, actor: actor, target: target,
	}, nil
}

func stageSAKeyIssue(ctx context.Context, policy *GrantPolicyWriters, tx pgx.Tx, actor domain.Subject, target domain.ServiceAccountID) (
	*policyPlan, *serviceAccountRestoreSnapshot, *serviceAccountStateClusterGrant, error) {
	budget := preparedAdministrativeReadBudget(ctx)
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return nil, nil, nil, err
	}
	cluster, err := readServiceAccountStateClusterGrant(ctx, tx, string(target))
	if err != nil {
		return nil, nil, nil, err
	}
	questions := newNativePolicyQuestions()
	if err = questions.add(actor, "v_update", "iam_service_account", string(target)); err != nil {
		return nil, nil, nil, err
	}
	if cluster.present {
		err = questions.scopeAdmin(actor, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID})
		if err != nil {
			return nil, nil, nil, err
		}
	}
	restore, err := discoverServiceAccountRestore(ctx, tx, string(target), actor, policy.bundle, questions, budget)
	if err != nil {
		return nil, nil, nil, err
	}
	in := policyWriteRequest{actor: actor, kind: kaname.AuthorityResource, global: true,
		owners: []kaname.AuthorityOwnerRef{{Kind: "service_account", ID: string(target)}}, nativeQuestions: questions,
		serviceRestore: restore, mutationSubjects: []domain.Subject{restore.target}}
	plan, err := policy.discoverPolicyPlanWithRows(ctx, tx, in, 1, budget)
	return plan, restore, cluster, err
}

func (p *SAKeyIssueWriter) enter(ctx context.Context, tx pgx.Tx, intent kaname.AuthorityWriteIntent, plan *policyPlan, target domain.ServiceAccountID) (*authorityWriteTx, error) {
	repo := p.login.policy.repo
	if repo.fullContract != nil {
		owners, err := json.Marshal(intent.Owners)
		if err != nil {
			return nil, err
		}
		return repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, nil, false, "decision", plan)
	}
	population := *plan.population
	encoded, err := population.json()
	if err != nil {
		return nil, err
	}
	id := intent.Bundle.Identity()
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT kaname.authority_sa_key_issue_enter_v1($1,$2,$3,$4,$5::jsonb,$6::oid,$7)`,
		string(target), id.ModelID, id.CatalogID, id.ProjectorVersion, encoded, p.login.runtimeOID, p.login.runtimeName).Scan(&at)
	if err != nil {
		return nil, err
	}
	return &authorityWriteTx{population: &population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}, nil
}

func (p *preparedSAKeyIssue) apply(ctx context.Context, bundle *granteffect.Bundle) (domain.ServiceAccountOAuthClient, error) {
	var zero domain.ServiceAccountOAuthClient
	w := newSemanticAuthorityWriter(p.authorityWriteTx, bundle)
	allowed, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(p.actor), "v_update", "iam_service_account:"+string(p.target))
	if err != nil {
		return zero, err
	}
	if !allowed {
		return zero, iamerr.ErrPermissionDenied
	}
	clusterAdmin := p.cluster.restoresAdmin(w.fence.decisionAt)
	if clusterAdmin {
		if err = grantpolicy.RequireScopeAdministration(ctx, w, p.actor, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}); err != nil {
			return zero, err
		}
	}
	restore, budget := p.restore, p.plan.nativeBudget
	if err = restore.materialized.validate(ctx, w.authorityWriteTx, bundle, budget); err != nil {
		return zero, err
	}
	if err = restore.validateStandingFacts(ctx, w.authorityWriteTx, clusterAdmin, budget); err != nil {
		return zero, err
	}
	if err = restore.verifyProjections(ctx, w); err != nil {
		return zero, err
	}
	sources := credentialReachableSAKeyBindings(restore.population.Bindings)
	reader := newServiceAccountRestoreApplyReader(w, p.plan, restore, saKeyIssueApplySQL)
	if err = grantpolicy.RequireServiceAccountRestoreGrant(ctx, reader, p.actor, restore.target, sources, restore.owned, granteffect.NewProofBudget()); err != nil {
		return zero, err
	}
	if err = restore.delegated.authorize(ctx, w, p.actor); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	const query = `SELECT ` + socCols + ` FROM kaname.authority_sa_key_issue_execute_v1($1)`
	return scanSAOAuthClient(w.tx.QueryRow(ctx, query, w.fence.decisionAt))
}

func credentialReachableSAKeyBindings(sources []grantsource.BindingSource) []grantsource.BindingSource {
	out := make([]grantsource.BindingSource, 0, len(sources))
	for _, source := range sources {
		b := source.Binding
		// This direct system relation is consumed only by the verified
		// module-certificate gate. Role rules and delegation stay in scope.
		if source.Role == nil && b.RoleID == "" && b.System && string(b.ResourceType) == "account" &&
			b.GrantedRelation == authzguard.RelationWriteRelation && len(b.Target.Resources) == 0 {
			continue
		}
		out = append(out, source)
	}
	return out
}

func saKeyIssueError(err error, row domain.ServiceAccountOAuthClient) error {
	if preparedCleanupFailed(err) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	if errors.Is(err, iamerr.ErrPermissionDenied) || errors.Is(err, iamerr.ErrFailedPrecondition) ||
		errors.Is(err, iamerr.ErrNotFound) {
		return err
	}
	if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
		return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "sa_key_issue_target_disabled":
			return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "ServiceAccount %s is disabled and cannot be issued a key", row.SvaID)
		case "sa_key_issue_actor":
			return iamerr.ErrPermissionDenied
		case "sa_key_provider_ref_unknown_provider":
			return workloadfed.ErrUnknownProvider
		case "sa_key_provider_ref_account_mismatch":
			return workloadfed.ErrAccountMismatch
		case "sa_key_provider_ref_purpose_mismatch":
			return workloadfed.ErrPurposeMismatch
		case "sa_key_provider_ref_chain_inactive", "sa_key_provider_ref_policy_not_ready":
			return workloadfed.ErrChainInactive
		case "sa_key_provider_ref_digest_mismatch":
			return workloadfed.ErrPolicyDigestMismatch
		case "sa_key_provider_ref_replacement_mismatch":
			return workloadfed.ErrReplacementMismatch
		case "federated_subject_bindings_provider_subject_uq":
			return workloadfed.ErrBindingAlreadyExists
		}
		switch pgErr.Code {
		case "P0002":
			return iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount credential target %s not found", row.SvaID)
		case "42501", "55000", "P1036", "54000":
			return errors.Join(iamerr.ErrUnavailable, err)
		case "22023":
			return iamerr.ErrInvalidArg
		}
	}
	if errors.Is(err, grantsource.ErrBindingSourceLimit) || errors.Is(err, kaname.ErrSourceReadLimit) || errors.Is(err, kaname.ErrSourceUnconfirmed) ||
		errors.Is(err, kaname.ErrCanonicalSourceInvalid) || errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	return mapErr(err, "SAKey.Issue", string(row.ID))
}

// Pin the verifier before trusting its answers about the closed SQL write surface.
const saKeyIssueReadinessSQL = `
SELECT current_user=session_user AND EXISTS(
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname'
    AND p.oid=to_regprocedure('kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
    AND p.proargnames=ARRAY['p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest']
    AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
    AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosqlbody IS NULL AND p.probin IS NULL
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='f191a979652588e8576de1744c900346eeab1722fd6e10293dfe6ef31cdd60d2'
    AND has_function_privilege(p.oid,'EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`
