// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type UserTokenIssueWriter struct {
	role     *RolePolicyWriters
	revision int64
	digest   string
	gen1     bool
}

// NewEnrolledUserTokenIssueWriter accepts the selected writer generation.
// Only exact direct grants on these service commands authorize their use. Each
// command also rechecks the database LOGIN independently of startup and Go.
func NewEnrolledUserTokenIssueWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*UserTokenIssueWriter, error) {
	if role == nil || role.policy == nil || role.policy.repo == nil || role.ValidateFor(role.shared, role.policy.bundle) != nil ||
		!role.shared.fullContract.profile.MatchesPublication(revision, digest) ||
		!role.policy.repo.fullContract.profile.MatchesPublication(revision, digest) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return verifyUserTokenIssueWriter(ctx, &UserTokenIssueWriter{role: role, revision: revision, digest: digest})
}

// NewStagedUserTokenIssueWriter enrolls the signed Gen1 participant using
// the separate, finite executor pool. It is valid for PREPARED and ACTIVE.
func NewStagedUserTokenIssueWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*UserTokenIssueWriter, error) {
	if primary == nil || primary.master == nil || seat == nil || seat.master == nil || seat.master == primary.master ||
		seat.slave != nil || primary.fullContract != nil || seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := primary.ValidateStagedWriterContract(ctx); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	role := &RolePolicyWriters{shared: primary, policy: policy}
	if err := primary.master.QueryRow(ctx, `SELECT oid,rolname::text FROM pg_catalog.pg_roles
		WHERE rolname=session_user AND current_user=session_user`).Scan(&role.runtimeOID, &role.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return verifyUserTokenIssueWriter(ctx, &UserTokenIssueWriter{role: role, gen1: true})
}

func verifyUserTokenIssueWriter(ctx context.Context, writer *UserTokenIssueWriter) (*UserTokenIssueWriter, error) {
	role := writer.role
	err := pgx.BeginTxFunc(ctx, role.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return verifyUserTokenIssueAdmission(ctx, tx, role.runtimeOID, role.runtimeName, role.policy.bundle.Identity(), writer.gen1)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return writer, nil
}

func verifyUserTokenIssueAdmission(ctx context.Context, tx pgx.Tx, runtimeOID uint32, runtimeName string, id grantcoverage.Identity, gen1 bool) error {
	if err := requireCredentialWriterProof(ctx, tx, userTokenIssueCommandsSQL, runtimeOID, runtimeName); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_user_token_issue_ready_v1()`); err != nil {
		return err
	}
	if !gen1 {
		return nil
	}
	const profile = `SELECT kaname.authority_staged_contract_validate_v3()
	  AND kaname.authority_role_actor_publication_matches_v1(0,'',$2)
	  AND EXISTS(SELECT FROM kaname.authority_protocol_read_bundle() b
	    WHERE (b.model_id,b.catalog_id,b.projector_version)=($1,$2,$3))`
	return requireCredentialWriterProof(ctx, tx, profile, id.ModelID, id.CatalogID, id.ProjectorVersion)
}

type preparedUserTokenIssue struct {
	*authorityWriteTx
	consumer *userTokenIssueConsumer
}

func (p *UserTokenIssueWriter) IssueUserToken(ctx context.Context, caller operations.Principal, row domain.UserOAuthClient) (domain.UserOAuthClient, error) {
	if p == nil || p.role == nil || row.ID.Validate() != nil {
		return domain.UserOAuthClient{}, kaname.ErrInvalidAuthorityFencePlan
	}
	if row.CreatedAt.IsZero() {
		return domain.UserOAuthClient{}, ErrIssuanceMomentRequired
	}
	pin, pinned := authzsnapshot.FromContext(ctx)
	if (p.revision > 0) != pinned || (pinned && (pin.Revision != p.revision || pin.Digest != p.digest || pin.CatalogID != p.role.policy.bundle.Identity().CatalogID)) {
		return domain.UserOAuthClient{}, errors.Join(iamerr.ErrUnavailable, kaname.ErrSourceUnconfirmed)
	}
	subject, ok := authzguard.SubjectFromPrincipal(caller)
	acting, present := authzguard.PrincipalSubject(ctx)
	if !ok || !present || acting != subject {
		return domain.UserOAuthClient{}, iamerr.ErrPermissionDenied
	}
	actor := domain.Subject{Type: domain.SubjectType(caller.Type), ID: domain.SubjectID(caller.ID)}
	questions := newNativePolicyQuestions()
	auth, err := prepareUserTokenIssueAuthority(ctx, p.role.policy.bundle, actor, row.UserID, questions)
	if err != nil {
		return domain.UserOAuthClient{}, err
	}
	row.SecretHash = bytes.Clone(row.SecretHash)
	row.Labels = maps.Clone(row.Labels)
	// PostgreSQL stores the issued instant at microsecond precision.
	row.CreatedAt = row.CreatedAt.UTC().Truncate(time.Microsecond)
	if row.ExpiresAt != nil {
		expiry := row.ExpiresAt.UTC().Truncate(time.Microsecond)
		row.ExpiresAt = &expiry
	}
	audit := domain.AuditEventID(newAuditEventID())
	conn, err := p.role.policy.repo.master.Acquire(ctx)
	if err != nil {
		return domain.UserOAuthClient{}, err
	}
	defer conn.Release()
	err = executePreparedAttempts(ctx, func(attempt context.Context) (*preparedUserTokenIssue, error) {
		return p.open(attempt, conn, auth, questions, row, audit)
	}, func(attempt context.Context, prepared *preparedUserTokenIssue) error {
		if err := prepared.consumer.apply(attempt); err != nil {
			return err
		}
		return shared.RecordIssue(attempt, prepared.tx, row)
	})
	if err != nil {
		if preparedCleanupFailed(err) {
			return domain.UserOAuthClient{}, errors.Join(iamerr.ErrUnavailable, err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return domain.UserOAuthClient{}, err
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42501" && pgErr.ConstraintName == "user_token_issue_grant_source" {
			return domain.UserOAuthClient{}, iamerr.ErrPermissionDenied
		}
		if errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
			(errors.As(err, &pgErr) && (pgErr.Code == "42501" || pgErr.Code == "P1036" || pgErr.Code == "55000" || pgErr.Code == "54000")) {
			return domain.UserOAuthClient{}, iamerr.ErrUnavailable
		}
		return domain.UserOAuthClient{}, mapErr(err, "UserToken.Issue", string(row.ID))
	}
	return row, nil
}

func (p *UserTokenIssueWriter) open(ctx context.Context, conn *pgxpool.Conn, auth *userTokenIssueAuthority,
	questions *nativePolicyQuestions, row domain.UserOAuthClient, audit domain.AuditEventID) (_ *preparedUserTokenIssue, err error) {
	policy := p.role.policy
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	in := policyWriteRequest{actor: auth.actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions}
	plan, err := policy.discoverPolicyPlanWithRows(ctx, snapshot, in, 0, preparedAdministrativeReadBudget(ctx))
	if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
		return nil, errors.Join(err, cleanup)
	}
	if err != nil {
		return nil, err
	}
	intent := plan.intent(auth.bundle)
	if err = validateAuthorityIntent(intent); err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = preparedEntryFailure(err, policyRollback(ctx, tx))
		}
	}()
	w, err := p.enter(ctx, tx, intent, plan)
	if err != nil {
		return nil, err
	}
	s := &userTokenIssueStorage{tx: tx, budget: plan.nativeBudget, actor: auth.actor, owner: row.UserID,
		credential: row.ID, kind: row.CredentialKind, algorithm: row.KeyAlgorithm, digest: row.SecretHash, audit: audit}
	consumer, err := s.bindConsumer(ctx, p, w, auth, row)
	if err != nil {
		return nil, err
	}
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return nil, err
	}
	return &preparedUserTokenIssue{w, consumer}, nil
}

func (p *UserTokenIssueWriter) enter(ctx context.Context, tx pgx.Tx, intent kaname.AuthorityWriteIntent, plan *policyPlan) (*authorityWriteTx, error) {
	repo := p.role.policy.repo
	if !p.gen1 {
		owners, err := json.Marshal(intent.Owners)
		if err != nil {
			return nil, err
		}
		return repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, intent.Plan.Accounts, false, "decision", plan)
	}
	if repo.fullContract != nil || p.revision != 0 || p.digest != "" || intent.Kind != kaname.AuthorityIdentity ||
		intent.Plan.Mode != kaname.AuthorityFenceGlobal || len(intent.Owners) != 0 || len(intent.Plan.Accounts) != 0 ||
		plan.population == nil || !plan.population.valid() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	population := *plan.population
	encoded, err := population.json()
	if err != nil {
		return nil, err
	}
	id := intent.Bundle.Identity()
	var at time.Time
	const entry = `SELECT kaname.authority_user_token_issue_enter_gen1_v1($1,$2,$3,$4::jsonb,$5::oid,$6)`
	if err := tx.QueryRow(ctx, entry, id.ModelID, id.CatalogID, id.ProjectorVersion, encoded, p.role.runtimeOID, p.role.runtimeName).Scan(&at); err != nil {
		return nil, err
	}
	return &authorityWriteTx{population: &population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}, nil
}

// The ordinary LOGIN must never possess these commands. The function owner
// must be the schema owner and the effective executor is the enrolled LOGIN.
const userTokenIssueExpectedCommands = `expected(signature,result,args,digest) AS (VALUES
 ('kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)','timestamptz'::regtype,ARRAY['p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],'baf7a02193a170b42baff0490a0821b63c97984e68eba162d05f01966f0156f4'),
 ('kaname.authority_user_token_issue_ready_v1()','boolean'::regtype,NULL::text[],'b9a3cb25c355ed87948868cf64010e02d2507bb34bd53c79ca713d672750ae6b'),
 ('kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)','void'::regtype,ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest'],'87cf9fa5a364e78fede8c16c4b6ac48a8e9e93f9cd36c17ca626f91ee034792b'),
 ('kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)','integer'::regtype,ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest','p_decision_at','p_rows'],'0799eecb8c506f9a0877edf6d60503249e79fecbf2ece1ae1a4abee1fff79761')
)`

const userTokenIssueCommandsSQL = `WITH ` + userTokenIssueExpectedCommands + `
SELECT current_user=session_user AND kaname.authority_role_actor_pair_ready_v1($1::oid,$2::text)
 AND EXISTS(SELECT FROM pg_catalog.pg_proc a JOIN pg_catalog.pg_namespace n ON n.oid=a.pronamespace AND n.nspowner=a.proowner
  JOIN pg_catalog.pg_language l ON l.oid=a.prolang AND l.lanname='plpgsql'
  WHERE a.oid='kaname._authority_user_token_issue_admission_v1(oid)'::regprocedure AND NOT a.prosecdef AND a.provolatile='s'
  AND a.prokind='f' AND a.prorettype='boolean'::regtype AND a.proparallel='u' AND NOT(a.proretset OR a.proisstrict OR a.proleakproof)
  AND a.prosupport=0 AND a.provariadic=0 AND a.pronargdefaults=0 AND a.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
  AND a.proargnames=ARRAY['p_executor'] AND a.probin IS NULL AND a.prosqlbody IS NULL
  AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(a.prosrc,'UTF8')),'hex')='49037a99f023a0ec4cc39bd9fbe3f8585916f08fc68bea6fe821476e9a0c5641'
  AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(a.proacl,pg_catalog.acldefault('f',a.proowner))) x WHERE x.grantee<>a.proowner))
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
  JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace AND n.nspowner=f.proowner
  WHERE t.tgrelid='kaname.user_oauth_clients'::regclass AND t.tgname='authority_user_token_issue'
  AND t.tgenabled='A' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgparentid=0
  AND f.oid='kaname._authority_user_token_issue_insert_v1()'::regprocedure AND NOT f.prosecdef
  AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(f.prosrc,'UTF8')),'hex')='4a93180a057f6d57b31b0bb592823aecde5e43ecd9db1f7f6cdaadf794db61fd')
 AND (SELECT count(*)=4 FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspname='kaname' AND n.nspowner=p.proowner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
 WHERE p.prosecdef AND p.prokind='f' AND p.provolatile=CASE WHEN e.result='boolean'::regtype THEN 's'::"char" ELSE 'v'::"char" END AND p.proparallel='u' AND p.prorettype=e.result
 AND NOT (p.proretset OR p.proisstrict OR p.proleakproof) AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
 AND p.proargnames IS NOT DISTINCT FROM e.args AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.protrftypes IS NULL
 AND p.probin IS NULL AND p.prosqlbody IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
  AND sibling.proname=p.proname AND sibling.oid<>p.oid)
 AND NOT pg_catalog.has_function_privilege($1::oid,p.oid,'EXECUTE')
 AND EXISTS(SELECT FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee=session_user::regrole
  AND a.grantee<>p.proowner AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
 AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
  WHERE a.grantee<>p.proowner AND (a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable)))`
