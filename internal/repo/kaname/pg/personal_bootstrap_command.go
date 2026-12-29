// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

// The issuer and Project.Create share one chain of catalog attestations.
// Check the whole chain under the authority barrier, including the private
// frontier. Picking an allowed digest independently at each call site would
// accept a partial upgrade. Pre-origin schemas retain their original checks.
const personalBootstrapGenerationSQL = `(
 SELECT CASE array_agg(encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex') ORDER BY spec.position)
  WHEN ARRAY['94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377',
             '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09',
             'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061',
             'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4'] THEN 1
  WHEN ARRAY['c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e',
             '17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015',
             'd6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c',
             '21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598'] THEN 2
 END FROM (VALUES
    (1,'kaname._authority_personal_bootstrap_frontier_v1(jsonb)',ARRAY['p_intent'],'void'::regtype,true,'v'),
    (2,'kaname.authority_personal_bootstrap_ready_v1()',NULL::text[],'boolean'::regtype,true,'s'),
    (3,'kaname._authority_project_create_gen1_dependencies_v1(oid)',ARRAY['p_executor'],'boolean'::regtype,false,'s'),
    (4,'kaname.authority_project_create_gen1_ready_v1(oid,text)',ARRAY['p_runtime','p_runtime_name'],'boolean'::regtype,true,'s')
 ) spec(position,signature,arg_names,returns_type,definer,volatility)
 JOIN pg_catalog.pg_proc fn ON fn.oid=pg_catalog.to_regprocedure(spec.signature)
 JOIN pg_catalog.pg_namespace ns ON ns.oid=fn.pronamespace AND ns.nspowner=fn.proowner
 JOIN pg_catalog.pg_language lang ON lang.oid=fn.prolang AND lang.lanname='plpgsql'
 CROSS JOIN personal_expected expected
 WHERE fn.prokind='f' AND fn.prosecdef=spec.definer AND fn.provolatile::text=spec.volatility
   AND fn.prorettype=spec.returns_type AND fn.proargnames IS NOT DISTINCT FROM spec.arg_names
   AND NOT (fn.proisstrict OR fn.proretset OR fn.proleakproof)
   AND fn.proargmodes IS NULL AND fn.proallargtypes IS NULL AND fn.pronargdefaults=0 AND fn.provariadic=0
   AND fn.proparallel='u' AND fn.prosupport=0 AND fn.procost=100 AND fn.prorows=0
   AND fn.probin IS NULL AND fn.prosqlbody IS NULL
   AND fn.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
   AND EXISTS (SELECT FROM pg_catalog.aclexplode(fn.proacl) acl
                WHERE acl.grantee=fn.proowner AND acl.grantor=fn.proowner AND acl.privilege_type='EXECUTE')
   AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(fn.proacl) acl WHERE acl.grantee<>fn.proowner
     AND (acl.grantee<>expected.executor OR acl.grantor<>fn.proowner OR acl.is_grantable OR acl.privilege_type<>'EXECUTE'))
   AND EXISTS (SELECT FROM pg_catalog.aclexplode(fn.proacl) acl WHERE acl.grantee=expected.executor)
       = (spec.position=2 OR (spec.position=4 AND expected.project_installed))
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc overload
   WHERE overload.pronamespace=fn.pronamespace AND overload.proname=fn.proname AND overload.oid<>fn.oid)
)`

const personalBootstrapIssuerReadinessSQL = `
WITH personal_expected(executor,project_installed) AS (
    SELECT current_user::regrole::oid, pg_catalog.has_function_privilege(current_user,
        pg_catalog.to_regprocedure('kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)'), 'EXECUTE')
)
SELECT current_user=session_user AND EXISTS (
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname' AND p.oid=to_regprocedure('kaname.authority_personal_bootstrap_ready_v1()')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT (p.proretset OR p.proisstrict OR p.proleakproof) AND p.pronargs=0 AND p.proargnames IS NULL
    AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=CASE (` + inviteServiceOriginSchemaSQL + `)
        WHEN false THEN 'a06e60c9feddbdeafaa9ac1ba4561055030e376966ec843d8d48193a2a655faa'
        WHEN true THEN CASE ` + personalBootstrapGenerationSQL + `
        WHEN 1 THEN '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09'
        WHEN 2 THEN '17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015'
    END
    END
    AND has_function_privilege(p.oid,'EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
        AND (a.grantee<>current_user::regrole OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`

type personalBootstrapAttempt struct {
	participant    *HumanAdmissionParticipant
	branch         string
	user           domain.UserID
	id             string
	key            []byte
	credential     domain.CodeDigest
	codeDeadline   time.Time
	inviteDeadline *time.Time
	decisionAt     time.Time
	used           bool
}

func (a *personalBootstrapAttempt) close() {
	if a != nil {
		clear(a.key)
		a.key = nil
		a.credential = ""
		a.codeDeadline = time.Time{}
		a.inviteDeadline = nil
	}
}

type personalBootstrapMirror struct {
	*writeTx
	attempt *personalBootstrapAttempt
}

func (w *personalBootstrapMirror) AccountsW() account.WriterIface {
	if !w.parallelPersonal() {
		return w.writeTx.AccountsW()
	}
	return &accountWriter{
		accountReader:    accountReader{tx: w.tx},
		ownerFKHintSink:  &w.ownerFKHint,
		parallelPersonal: true,
	}
}

func (w *personalBootstrapMirror) parallelPersonal() bool {
	_, parallel := w.tx.(*parallelRegistrationTx)
	return parallel && w.attempt != nil && w.attempt.id != ""
}

func (w *personalBootstrapMirror) ProjectsW() project.WriterIface {
	if w.attempt.id == "" {
		return w.writeTx.ProjectsW()
	}
	return &personalBootstrapProjectWriter{
		projectWriter: projectWriter{
			projectReader:    projectReader{tx: w.tx},
			parallelPersonal: w.parallelPersonal(),
		},
		decisionAt: w.attempt.decisionAt,
	}
}

type personalBootstrapProjectWriter struct {
	projectWriter
	decisionAt time.Time
}

func (w *personalBootstrapProjectWriter) Insert(ctx context.Context, p domain.Project) (domain.Project, error) {
	if w.decisionAt.IsZero() {
		return domain.Project{}, kaname.ErrSourceUnconfirmed
	}
	return w.insertAt(ctx, p, w.decisionAt)
}

// WithPersonalBootstrapExecutor verifies the independently authenticated issuer
// once at startup. Every issued ticket is also checked against live enrollment.
func (p *HumanAdmissionParticipant) WithPersonalBootstrapExecutor(ctx context.Context, seat *Repository) (*HumanAdmissionParticipant, error) {
	if p == nil || p.repo == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	active, err := p.repo.accountCreationActive(ctx)
	if err != nil || !active {
		return p, err
	}
	if seat == nil || seat.master == nil || seat.master == p.repo.master || !sameAuthorityEndpoint(p.repo, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	command, err := NewStagedAccountCreation(ctx, p.repo, seat, p.bundle)
	if err != nil || command == nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var ready bool
		if err := tx.QueryRow(ctx, personalBootstrapIssuerReadinessSQL).Scan(&ready); err != nil || !ready {
			return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
		}
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_personal_bootstrap_ready_v1()`).Scan(&ready); err != nil || !ready {
			return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	copy := *p
	copy.personal = seat
	return &copy, nil
}

type personalAdmissionQueueLock string

const (
	noPersonalAdmissionQueueLock personalAdmissionQueueLock = ""
	personalAdmissionMailLock    personalAdmissionQueueLock = `LOCK TABLE ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT`
	personalAdmissionAuditLock   personalAdmissionQueueLock = `LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT`
	personalAdmissionBothLocks   personalAdmissionQueueLock = `LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT`
)

func (s *RegistrationStore) beginPersonalAdmissionSession(ctx context.Context, branch string, user domain.UserID, queueLock personalAdmissionQueueLock) (*humanSessionWriter, error) {
	if s == nil || !s.participantConfigured || s.participant == nil || s.participant.personal == nil {
		return s.beginAdmissionSession(ctx)
	}
	ticketUser := user
	if branch == "recovery" && user == "" {
		// В обеих полосах до проверки кода нужен одинаковый вызов executor.
		// Служебный ID исключён из формы личности для активации.
		ticketUser = "usr-recovery-no-row-"
	}
	ticket := &personalBootstrapAttempt{participant: s.participant, branch: branch, user: user}
	// Autocommit releases the finite executor connection before the primary
	// connection is requested. No ceremony lock or transaction spans both.
	err := func() error {
		finishTicket := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationTicket)
		defer finishTicket()
		return s.participant.personal.master.QueryRow(ctx,
			`SELECT ticket_id::text,secret FROM kaname.authority_personal_bootstrap_ticket_issue_v1($1,nullif($2,''))`,
			branch, string(ticketUser)).Scan(&ticket.id, &ticket.key)
	}()
	if err != nil || len(ticket.key) != sha256.Size || ticket.id == "" {
		ticket.close()
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	w, err := s.beginAdmissionSession(ctx)
	if err != nil {
		ticket.close()
		return nil, err
	}
	// Reserve the operation's queue modes before taking the person lock.
	// Invitation activation and recovery reserve both modes used by
	// the signed command, including recovery for a missing subject.
	if queueLock != noPersonalAdmissionQueueLock {
		if _, err := w.tx.Exec(ctx, string(queueLock)); err != nil {
			ticket.close()
			var e *pgconn.PgError
			if errors.As(err, &e) && e.Code == "55P03" {
				err = errors.Join(kaname.ErrAuthorityClassificationChanged, err)
			}
			return nil, preparedEntryFailure(err, policyRollback(ctx, w.tx))
		}
	}
	// Discard verification tickets on the two paths that cannot activate.
	if ticketUser != user || (branch == "verification" && queueLock != personalAdmissionBothLocks) {
		ticket.close()
		return w, nil
	}
	w.personal = ticket
	return w, nil
}

func (w *personalBootstrapMirror) PreparePersonalBootstrap(ctx context.Context, in kaname.PersonalBootstrapIntent) (result error) {
	finish := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationBootstrapPrepare)
	defer finish()
	defer func() {
		var pe *pgconn.PgError
		if errors.As(result, &pe) && pe.Code == "55P03" {
			result = errors.Join(kaname.ErrAuthorityClassificationChanged, result)
		}
	}()
	a := w.attempt
	if a != nil && a.id == "" {
		return bindParallelRegistration(ctx, w.tx, in)
	}
	if a == nil || a.used || len(a.key) != sha256.Size || in.Fresh != (a.branch == "fresh") ||
		(!in.Fresh && (a.user != in.UserID || a.credential == "" || in.PreviousAccount == "" || in.Actor != string(in.UserID))) ||
		(in.Fresh && (a.user != "" || a.credential != "" || in.PreviousAccount != "" || in.Actor != "system")) {
		return iamerr.ErrPermissionDenied
	}
	a.used = true
	defer a.close()
	encoded, err := json.Marshal(in)
	if err != nil {
		return err
	}
	budget := preparedAdministrativeReadBudget(ctx)
	if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	prepareSQL := `SELECT kaname.authority_personal_bootstrap_prepare_v1($1::uuid,$2,$3::jsonb,$4)`
	clockSQL := `SELECT decision_at,digest FROM kaname.authority_personal_bootstrap_clock_v1($1::uuid)`
	acceptSQL := `SELECT kaname.authority_personal_bootstrap_accept_v1($1::uuid,$2::bytea)`
	if w.parallelPersonal() {
		prepareSQL = `SELECT kaname.authority_parallel_personal_prepare_v2($1::uuid,$2,$3::jsonb,$4)`
		clockSQL = `SELECT decision_at,digest FROM kaname.authority_parallel_personal_clock_v2($1::uuid)`
		acceptSQL = `SELECT kaname.authority_parallel_personal_accept_v2($1::uuid,$2::bytea)`
	}
	_, err = w.tx.Exec(ctx, prepareSQL, a.id, a.branch, encoded, string(a.credential))
	if err != nil {
		var pgErr *pgconn.PgError
		if in.Fresh && errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "users_email_unique" {
			return iamerr.ErrAlreadyExists
		}
		return fmt.Errorf("prepare personal bootstrap ticket: %w", err)
	}
	grant, err := preparePersonalBootstrapGrant(ctx, w.tx, a.participant.bundle, in, budget)
	if err != nil {
		return fmt.Errorf("capture personal bootstrap grant sources: %w", err)
	}
	if err = grant.Recheck(ctx, w.tx); err != nil {
		return fmt.Errorf("recheck personal bootstrap grant sources: %w", err)
	}
	if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	var at time.Time
	var digest []byte
	if err = w.tx.QueryRow(ctx, clockSQL, a.id).Scan(&at, &digest); err != nil {
		return a.clockError(err)
	}
	if len(digest) != sha256.Size || at.IsZero() {
		return kaname.ErrSourceUnconfirmed
	}
	if err = grant.Authorize(ctx, w.tx, at.UTC()); err != nil {
		return fmt.Errorf("authorize personal bootstrap grant: %w", err)
	}
	tag := hmac.New(sha256.New, a.key)
	_, _ = tag.Write(digest)
	sig := tag.Sum(nil)
	defer clear(sig)
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return err
	}
	_, err = w.tx.Exec(ctx, acceptSQL, a.id, sig)
	if err != nil {
		return fmt.Errorf("accept personal bootstrap ticket: %w", err)
	}
	a.decisionAt = at.UTC()
	return nil
}

// The signed clock uses one exception for two deadlines. Both deadlines
// come from the rows held by this attempt. Delay the public classification
// until the transaction has actually rolled back.
type personalDecisionExpired struct {
	codeDeadline time.Time
	inviteFirst  bool
}

func (*personalDecisionExpired) Error() string { return "personal activation deadline reached" }

func (a *personalBootstrapAttempt) clockError(err error) error {
	// Only the clock statement's own error establishes expiry. A joined
	// transport, cancellation or cleanup error has an uncertain outcome.
	db, direct := err.(*pgconn.PgError)
	if (a.branch == "verification" || a.branch == "recovery") &&
		!a.codeDeadline.IsZero() && direct && db != nil &&
		db.Code == "42501" && db.Message == "personal invitation expired" {
		return &personalDecisionExpired{
			codeDeadline: a.codeDeadline,
			inviteFirst:  a.inviteDeadline != nil && a.inviteDeadline.Before(a.codeDeadline),
		}
	}
	return fmt.Errorf("read personal bootstrap decision clock: %w", err)
}

func (s *RegistrationStore) resolvePersonalDeadline(ctx context.Context, err error) error {
	var expired *personalDecisionExpired
	if err == nil || preparedCleanupFailed(err) || !errors.As(err, &expired) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// A tied or earlier code deadline is sufficient to reject the code.
	// When the invitation expired first the code may also have expired.
	// Only disclose the invitation if the primary can still prove the
	// exact matched code was in time. No second connection is held during
	// the write, and no application data or ticket is read after rollback.
	if expired.inviteFirst {
		var valid bool
		if e := s.pool.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, expired.codeDeadline).Scan(&valid); e != nil {
			return fmt.Errorf("confirm admission deadline after rollback: %w", e)
		}
		if valid {
			return humansession.ErrInviteNotValid
		}
	}
	return humansession.ErrAdmissionCodeExpired
}

var _ kaname.PersonalBootstrapWriter = (*personalBootstrapMirror)(nil)
