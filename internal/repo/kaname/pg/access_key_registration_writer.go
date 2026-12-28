// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	accesskeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzplan"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AccessKeyRegistrationWriter struct {
	role     *RolePolicyWriters
	revision int64
	digest   string
}

func NewEnrolledAccessKeyRegistrationWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*AccessKeyRegistrationWriter, error) {
	if role == nil || role.policy == nil || role.ValidateFor(role.shared, role.policy.bundle) != nil ||
		!role.shared.fullContract.profile.MatchesPublication(revision, digest) ||
		!role.policy.repo.fullContract.profile.MatchesPublication(revision, digest) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return verifyAccessKeyRegistrationWriter(ctx, role, revision, digest)
}

func NewStagedAccessKeyRegistrationWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*AccessKeyRegistrationWriter, error) {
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
	return verifyAccessKeyRegistrationWriter(ctx, role, 0, "")
}

func (r *Repository) AccessKeyRegistrationAdmissionActive(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var active bool
	err := pgx.BeginTxFunc(ctx, r.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(bool_and(tgenabled='A'),false),
		  count(*)=2 AND (bool_and(tgenabled='A') OR bool_and(tgenabled='D'))
		  FROM pg_catalog.pg_trigger WHERE tgrelid='kaname.user_access_keys'::regclass
		    AND (tgname,tgtype) IN (('authority_access_key_registration_row',23),('authority_access_key_registration_no_truncate',34))
		    AND tgfoid=pg_catalog.to_regprocedure('kaname._authority_access_key_registration_guard_v1()')
		    AND NOT tgisinternal AND tgparentid=0`).Scan(&active, &valid); err != nil {
			return err
		}
		if !valid {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	return active, err
}

func verifyAccessKeyRegistrationWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*AccessKeyRegistrationWriter, error) {
	err := pgx.BeginTxFunc(ctx, role.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return verifyAccessKeyRegistrationAdmission(ctx, tx, role.runtimeOID, role.runtimeName, role.policy.bundle.Identity(), revision, digest)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &AccessKeyRegistrationWriter{role, revision, digest}, nil
}

func verifyAccessKeyRegistrationAdmission(ctx context.Context, tx pgx.Tx, runtimeOID uint32, runtimeName string, id grantcoverage.Identity, revision int64, digest string) error {
	if err := requireCredentialWriterProof(ctx, tx, accessKeyRegistrationReadinessSQL, runtimeOID); err != nil {
		return err
	}
	return requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_access_key_registration_ready_v1($1::oid,$2,$3,$4,$5,$6,$7)`,
		runtimeOID, runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest)
}

func (p *AccessKeyRegistrationWriter) RegisterAccessKey(ctx context.Context, command accesskeys.RegistrationCommand) (domain.AccessKey, error) {
	var zero domain.AccessKey
	if p == nil || p.role == nil || p.role.policy == nil {
		return zero, iamerr.ErrUnavailable
	}
	if command.Actor == "" || command.Actor != command.Key.UserID || string(command.Actor) != authzguard.HumanUserID(ctx) {
		return zero, iamerr.ErrPermissionDenied
	}
	challenge, key := command.Challenge, command.Key
	if challenge.Validate() != nil || challenge.UserID != command.Actor || challenge.Purpose != domain.ChallengeForRegistration ||
		challenge.ConsumedAt != nil || key.Validate() != nil || len(key.UserHandle) != 0 || key.LastUsedAt != nil ||
		key.Discoverability == domain.DiscoverabilityNotDiscoverable || command.Freshness.Microseconds() < 1 {
		return zero, iamerr.ErrInvalidArg
	}
	policy := p.role.policy
	pin, pinned := authzsnapshot.FromContext(ctx)
	if (p.revision > 0) != pinned || (pinned && (pin.Revision != p.revision || pin.Digest != p.digest || pin.CatalogID != policy.bundle.Identity().CatalogID)) {
		return zero, iamerr.ErrUnavailable
	}
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(command.Actor)}
	questions := newNativePolicyQuestions()
	auth, err := prepareAccessKeyRegistrationAuthority(policy.bundle, actor, questions)
	if err != nil {
		return zero, err
	}
	image, err := json.Marshal(map[string]any{
		"id": key.ID, "user_id": key.UserID, "credential_id": "\\x" + hex.EncodeToString(key.CredentialID),
		"public_key": "\\x" + hex.EncodeToString(key.PublicKey), "algorithm": key.Algorithm, "sign_count": key.SignCount,
		"name": key.Name, "description": key.Description, "created_at": key.CreatedAt, "discoverability": key.Discoverability,
	})
	if err != nil {
		return zero, err
	}
	id := policy.bundle.Identity()
	args := []any{command.Actor, image, command.Account, challenge.Challenge, challenge.IssuedAt, challenge.ExpiresAt,
		command.Freshness.Microseconds(), newAuditEventID(), p.role.runtimeOID, p.role.runtimeName,
		id.ModelID, id.CatalogID, id.ProjectorVersion, p.revision, p.digest}
	conn, err := policy.repo.master.Acquire(ctx)
	if err != nil {
		return zero, err
	}
	defer conn.Release()
	var persisted domain.AccessKey
	err = executePreparedAttempts(ctx, func(ctx context.Context) (*authorityWriteTx, error) {
		return p.open(ctx, conn, auth, questions, args)
	}, func(ctx context.Context, w *authorityWriteTx) error {
		if err := auth.evaluate(ctx, w); err != nil {
			return err
		}
		const query = `SELECT ` + accessKeyCols + ` FROM kaname.authority_access_key_registration_execute_v1($1)`
		var err error
		persisted, err = scanAccessKey(w.tx.QueryRow(ctx, query, w.fence.decisionAt))
		if err != nil {
			return err
		}
		return shared.RecordOperationEffect(ctx, w.tx)
	})
	if err != nil {
		return zero, accessKeyRegistrationError(err, key.ID)
	}
	return persisted, nil
}

type accessKeyRegistrationAuthority struct {
	bundle *granteffect.Bundle
	actor  domain.Subject
}

func prepareAccessKeyRegistrationAuthority(bundle *granteffect.Bundle, actor domain.Subject, questions *nativePolicyQuestions) (*accessKeyRegistrationAuthority, error) {
	if actor.Type != domain.SubjectTypeUser || actor.Validate() != nil || bundle.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	model, err := authzplan.ParseModel(bundle.ModelSource())
	if err != nil {
		return nil, err
	}
	if err := validateUserTokenIssueModel(model); err != nil {
		return nil, err
	}
	if err := questions.add(actor, "token_issuer", "iam_user", string(actor.ID)); err != nil {
		return nil, err
	}
	return &accessKeyRegistrationAuthority{bundle, actor}, nil
}

func (a *accessKeyRegistrationAuthority) evaluate(ctx context.Context, w *authorityWriteTx) error {
	if w == nil || w.closed || w.tx == nil || w.nativeRead == nil || !w.nativeRead.global ||
		w.fence.mode != kaname.AuthorityFenceGlobal || w.fence.decisionAt.IsZero() {
		return kaname.ErrSourceUnconfirmed
	}
	user := string(a.actor.ID)
	subject := "user:" + user
	object := "iam_user:" + user
	if authzguard.HumanUserID(ctx) != user {
		return iamerr.ErrPermissionDenied
	}
	if err := w.nativeRead.boundary.requireQuestion(a.bundle, subject, "token_issuer", object); err != nil {
		return err
	}
	checker := newAdministrativeSourceChecker(w, a.bundle, func(_ *nativeAdministrativeSources,
		_ context.Context, f relverdict.AdministrativeFact, _ *relverdict.AdministrativeReadBudget) (bool, error) {
		if f.QuestionSubject != subject || f.QuestionObjectType != "iam_user" || f.QuestionObjectID != user ||
			f.QuestionRelation != "token_issuer" || f.ObjectType != "iam_user" || f.ObjectID != user ||
			f.Relation != "subject" || f.ConditionName != "" || len(f.ConditionParameters) != 0 {
			return false, relverdict.ErrAdministrativeSourceUnconfirmed
		}
		return f.Subject == subject, nil
	})
	allowed, err := checker.Check(ctx, subject, "token_issuer", object)
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	return ctx.Err()
}

func (p *AccessKeyRegistrationWriter) open(ctx context.Context, conn *pgxpool.Conn, auth *accessKeyRegistrationAuthority,
	questions *nativePolicyQuestions, args []any) (_ *authorityWriteTx, err error) {
	policy := p.role.policy
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	req := policyWriteRequest{actor: auth.actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions}
	plan, err := policy.discoverPolicyPlanWithRows(ctx, snapshot, req, 0, preparedAdministrativeReadBudget(ctx))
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
	// This dedicated stage has one held row per participant, challenge, handle,
	// session, quota and audit before the final policy clock.
	if err = chargeNativePolicyBudget(plan.nativeBudget, 128, 128); err != nil {
		return nil, err
	}
	const prepare = `SELECT kaname.authority_access_key_registration_prewait_v1(
	  $1,$2::jsonb,$3,$4,$5,$6,$7,$8,$9::oid,$10,$11,$12,$13,$14,$15)`
	var source struct {
		Handle string `json:"handle"`
		Email  string `json:"email"`
	}
	var encoded []byte
	if err = tx.QueryRow(ctx, prepare, args...).Scan(&encoded); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(encoded, &source); err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	raw, err := hex.DecodeString(source.Handle)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	handle, err := domain.RestoreCeremonyHandle(raw)
	if err != nil || handle.CarriesNoNameOf(domain.User{ID: domain.UserID(auth.actor.ID), Email: domain.Email(source.Email)}) != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return nil, err
	}
	return w, nil
}

func (p *AccessKeyRegistrationWriter) enter(ctx context.Context, tx pgx.Tx, intent kaname.AuthorityWriteIntent, plan *policyPlan) (*authorityWriteTx, error) {
	repo := p.role.policy.repo
	if repo.fullContract != nil {
		owners, err := json.Marshal(intent.Owners)
		if err != nil {
			return nil, err
		}
		return repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, intent.Plan.Accounts, false, "decision", plan)
	}
	if p.revision != 0 || p.digest != "" || intent.Kind != kaname.AuthorityIdentity ||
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
	const entry = `SELECT kaname.authority_access_key_registration_enter_gen1_v1($1,$2,$3,$4::jsonb,$5::oid,$6)`
	if err := tx.QueryRow(ctx, entry, id.ModelID, id.CatalogID, id.ProjectorVersion, encoded, p.role.runtimeOID, p.role.runtimeName).Scan(&at); err != nil {
		return nil, err
	}
	return &authorityWriteTx{population: &population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}, nil
}

func accessKeyRegistrationError(err error, keyID domain.AccessKeyID) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "access_key_registration_actor":
			return iamerr.ErrPermissionDenied
		case "access_key_registration_consumed":
			return accesskeys.ErrRegistrationChallengeConsumed
		case "access_key_registration_expired":
			return accesskeys.ErrRegistrationChallengeExpired
		case "access_key_registration_stale":
			return accesskeys.ErrRegistrationSessionStale
		}
		switch pgErr.Code {
		case "42501", "55000", "P1036", "54000":
			return errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	if errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
		errors.Is(err, kaname.ErrCanonicalSourceInvalid) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	return mapErr(err, "AccessKey.Insert", string(keyID))
}

var _ accesskeys.ProtectedRegistrationWriter = (*AccessKeyRegistrationWriter)(nil)

const accessKeyRegistrationReadinessSQL = `
SELECT current_user=session_user AND EXISTS(
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname'
    AND p.oid=to_regprocedure('kaname.authority_access_key_registration_ready_v1(oid,text,text,text,text,bigint,text)')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
    AND p.proargnames=ARRAY['p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest']
    AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosqlbody IS NULL AND p.probin IS NULL
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='fbf3aa73ffd3dfc64ae17d487f134ffa1e5f64dc5c5c6ad5819f1b6bceb3085b'
    AND NOT has_function_privilege($1::oid,p.oid,'EXECUTE')
    AND EXISTS(SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=session_user::regrole
           AND a.grantor=p.proowner AND NOT a.is_grantable AND a.privilege_type='EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`
