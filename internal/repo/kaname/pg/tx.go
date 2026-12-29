// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// tx.go — реализация Reader/Writer-TX поверх pgx.Tx.
//
// Wires per-aggregate Reader/Writer implementations (account, project, user,
// service_account, group, role, access_binding) onto a single tx. Each
// per-aggregate reader/writer lives in its own file.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// readTx — kaname.Reader поверх pgx.Tx (TxOptions{AccessMode: ReadOnly}).
type readTx struct {
	view publicView
	tx   pgx.Tx
}

func (r *readTx) Accounts() account.ReaderIface { return &accountReader{tx: r.tx} }

func (r *readTx) Projects() project.ReaderIface {
	return &projectReader{tx: r.tx, view: r.view}
}
func (r *readTx) Users() user.ReaderIface {
	return &userReader{tx: r.tx, view: r.view}
}
func (r *readTx) ServiceAccounts() service_account.ReaderIface {
	return &saReader{tx: r.tx, view: r.view}
}
func (r *readTx) Groups() group.ReaderIface {
	return &groupReader{tx: r.tx, view: r.view}
}
func (r *readTx) Roles() role.ReaderIface {
	return &roleReader{tx: r.tx, view: r.view}
}
func (r *readTx) AccessBindings() access_binding.ReaderIface {
	return &abReader{tx: r.tx, view: r.view}
}

func (r *readTx) Visibility() visibility.ReaderIface {
	return &visibilityReader{tx: r.tx}
}

func (r *readTx) Commit(ctx context.Context) error   { return r.tx.Commit(ctx) }
func (r *readTx) Rollback(ctx context.Context) error { return r.tx.Rollback(ctx) }

// writeTx — kaname.Writer поверх pgx.Tx (RW).
type writeTx struct {
	accountAdmission      *authorityFence
	installationOperation *pendingInstallationOperation
	readTx
	// ownerFKHint — owner id of the account inserted on this tx (if any). Set by
	// accountWriter.Insert via the AccountsW sink; consumed by Commit to render the
	// canonical "User <id> not found" text when the DEFERRABLE accounts_owner_fk
	// fires at commit-time (see Commit below).
	ownerFKHint string
	// membershipHint — «человек|аккаунт» снимаемого членства, поставленный
	// `userWriter.RemoveMembership`. Читается Commit'ом: отложенный триггер
	// `membership_carrying_rights_is_kept` (472002) отвергает снятие членства,
	// несущего живую выдачу, НА КОММИТЕ — и без подсказки текст отказа не смог бы
	// назвать ни человека, ни аккаунт.
	membershipHint string
}

func (w *writeTx) AccountsW() account.WriterIface {
	return &accountWriter{
		accountReader:   accountReader{tx: w.tx},
		ownerFKHintSink: &w.ownerFKHint,
	}
}

func (w *writeTx) ProjectsW() project.WriterIface {
	return &projectWriter{projectReader: projectReader{tx: w.tx}}
}
func (w *writeTx) UsersW() user.WriterIface {
	return &userWriter{
		userReader:       userReader{tx: w.tx},
		membershipWriter: w,
	}
}
func (w *writeTx) ServiceAccountsW() service_account.WriterIface {
	return &saWriter{saReader: saReader{tx: w.tx}}
}
func (w *writeTx) GroupsW() group.WriterIface {
	return &groupWriter{groupReader: groupReader{tx: w.tx}}
}
func (w *writeTx) RolesW() role.WriterIface {
	return &roleWriter{roleReader: roleReader{tx: w.tx}}
}
func (w *writeTx) AccessBindingsW() access_binding.WriterIface {
	return &abWriter{abReader: abReader{tx: w.tx}}
}

// Commit overrides readTx.Commit for the write path so a constraint violation
// that only surfaces at COMMIT — notably the DEFERRABLE INITIALLY DEFERRED
// accounts_owner_fk (a non-existent account owner is NOT caught by the INSERT
// statement) — is translated through the constraint-aware SQLSTATE→sentinel
// bridge instead of leaking the raw *pgconn.PgError to the caller, which would
// hit shared.MapRepoErr's sentinel-only INTERNAL fallback and misclassify a
// tenant-precondition failure as codes.Internal "internal error". The owner-id
// hint (recorded by accountWriter.Insert) yields the canonical Kachō
// "User <id> not found" FailedPrecondition text. mapErr(nil, …) is nil-safe.
func (w *writeTx) Commit(ctx context.Context) error {
	return w.mapCommitError(ctx, w.tx.Commit(ctx))
}

func (w *writeTx) mapCommitError(ctx context.Context, err error) error {
	// Prepared executor сохраняет первичную причину подтверждённого abort до
	// исчерпания общего budget; остальные constraint mappings не меняются.
	if err != nil && preparedSingleEntry(ctx) && preparedRetryable(err, true) {
		return err
	}
	// Отложенные проверки срабатывают ЗДЕСЬ, и подсказка выбирается по тому, кто
	// её оставил. Две подсказки на одной транзакции взаимоисключающи по предмету:
	// одна ставится вставкой аккаунта, другая — снятием членства, и ни один
	// путь use-case не делает обоих.
	if w.membershipHint != "" {
		return mapErr(err, "Membership.Remove", w.membershipHint)
	}
	return mapErr(err, "", w.ownerFKHint)
}

// EmitAuditEvent appends one durable audit_outbox compliance row on THIS
// writer-tx's pgx.Tx (atomic with the surrounding mutation — запрет #10). The
// emit logic is shared with the service.AuditOutboxEmitter adapter via
// insertAuditEventTx (single source of truth: 22-char `evt_…` id guard,
// status='pending').
func (w *writeTx) EmitAuditEvent(ctx context.Context, ev service.AuditEvent) error {
	return insertAuditEventTx(ctx, w.tx, ev)
}

// EmitFGARelationWrite appends N FGA owner/hierarchy tuple-write intent rows
// into kaname.fga_outbox (event_type='fga.tuple.write') on THIS writer-tx's
// pgx.Tx — atomic with the surrounding resource INSERT (запрет #10). Reuses the
// shared fga_outbox.EmitWriteTx helper (single source of truth with the
// access_binding emit + InternalIAMService.RegisterResource relay), so a
// rolled-back create leaves no orphan intent and a committed create always leaves
// the owner-tuple intent for the live drainer to deliver.
func (w *writeTx) EmitFGARelationWrite(ctx context.Context, tuples []service.RelationTuple) error {
	return fga_outbox.EmitWriteTx(ctx, w.tx, serviceTuplesToClients(tuples))
}

// EmitFGARelationDelete — symmetric tuple-delete intent emit (event_type=
// 'fga.tuple.delete') on THIS writer-tx (resource Delete co-commit).
func (w *writeTx) EmitFGARelationDelete(ctx context.Context, tuples []service.RelationTuple) error {
	return fga_outbox.EmitDeleteTx(ctx, w.tx, serviceTuplesToClients(tuples))
}

// EmitReconcileEvent enqueues a resource_reconcile_outbox event on THIS
// writer-tx: an IAM-OWN-resource label change (Project/Account.Update
// with labels in the mask) co-commits a reconcile trigger so the selector
// reconciler re-evaluates iam-direct selector bindings that match/no-longer-match
// the object — parity with the mirror-change trigger (resource_mirror
// upsert co-commits the same event). Atomic with the UPDATE (ban #10): a
// rolled-back update leaves no orphan event. eventType is "mirror.upsert" |
// "mirror.delete" (reused literals — an iam-direct label change is an upsert).
func (w *writeTx) EmitReconcileEvent(ctx context.Context, eventType, objectType, objectID string) error {
	return reconcile_outbox.EmitTx(ctx, w.tx, eventType, objectType, objectID)
}

// EmitReconcileEventWithID identifies this insert for the create's detached pass.
func (w *writeTx) EmitReconcileEventWithID(ctx context.Context, eventType, objectType, objectID string) (int64, error) {
	return reconcile_outbox.EmitTxWithID(ctx, w.tx, eventType, objectType, objectID)
}

// EmitInviteMail ставит намерение отправить письмо приглашения на ЭТОЙ
// writer-транзакции — атомарно со строкой приглашения (ban #10) — и ПРЕЖДЕ
// списывает окно частоты адресата (приёмка ID-MAIL-1, MAIL-25). Откат
// приглашения снимает и намерение, и списание: письма о приглашении, которого
// не случилось, не бывает by construction, и окно за него не платит.
//
// Порядок несущий: сперва списание, потом постановка. Сверхнормативное
// намерение в очередь не попадает, а вызов отвечает «не поставлено» — не
// ошибкой: отказ по частоте обязан быть неотличим для вызывающего от ответа в
// норме (Р9), и различать их вправе только счётчик исходов у use-case.
func (w *writeTx) EmitInviteMail(ctx context.Context, intent outboxtypes.InviteMailIntent) (bool, error) {
	// ResendInvite runs asynchronously. An earlier membership check or
	// operation admission cannot authorize mail after suspension.
	if err := w.requireMembershipAccount(ctx, domain.AccountID(intent.AccountID)); err != nil {
		return false, err
	}
	admitted, err := chargeInviteMailWindowTx(ctx, w.tx, mailWindowInvite, intent.To, intent.Limit)
	if err != nil {
		return false, err
	}
	if !admitted {
		return false, nil
	}
	if err := invite_mail_outbox.EmitTx(ctx, w.tx, intent.UserID, intent.AccountID, intent.To, intent.LoginURL); err != nil {
		return false, err
	}
	return true, nil
}

// chargeInviteMailWindowTx списывает одно письмо из окна адресата ОДНИМ
// оператором — тем же приёмом, каким триггер темпа приёма личности держит темп
// приёма личности (миграция 20260916100000, таблица `invite_mail_windows`).
//
// Ветвь ВСТАВКИ — первое письмо адресату за всю жизнь установки: проходит
// безусловно. Ветвь ПРАВКИ берёт блокировку строки окна, поэтому конкурирующий
// писатель ждёт коммита первого и видит его результат; переход в следующее окно
// и списание считаются одним выражением, а условие `WHERE` отвергает правку,
// когда окно полно. Ноль затронутых строк означает ровно одно — окно полно.
// Это не check-then-act: решение уже принято оператором, а Go лишь читает
// число затронутых строк.
//
// Непозитивное ограничение — ОТКАЗ, а не «сколько угодно»: значения «без
// ограничения» у ручки не существует (MAIL-43), и здесь оно не изобретается.
//
// Окно — у ПАРЫ «вид письма, адрес» (kaname#456): приглашение и восстановление
// списываются каждое своим окном под той же величиной ограничения — одно
// ограничение на каждый наш глагол, отправляющий письмо (Р22), и письмо одного
// вида не выедает окно другого.
func chargeInviteMailWindowTx(ctx context.Context, tx pgx.Tx, kind mailWindowKind, to string, limit outboxtypes.InviteMailRateLimit) (bool, error) {
	if limit.MaxPerWindow <= 0 || limit.Window <= 0 {
		return false, fmt.Errorf(
			"invite mail rate limit: max-per-window=%d window=%s — both must be positive; there is "+
				"no value meaning «unlimited», and a letter is not sent under an undeclared cap",
			limit.MaxPerWindow, limit.Window)
	}
	recipient := strings.ToLower(strings.TrimSpace(to))
	if recipient == "" {
		return false, fmt.Errorf("invite mail rate limit: recipient required — a window belongs to an address")
	}
	windowSeconds := int64(limit.Window / time.Second)
	if windowSeconds < 1 {
		windowSeconds = 1
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO invite_mail_windows AS w (kind, recipient, window_started_at, sent, updated_at)
		VALUES ($4, $1, now(), 1, now())
		ON CONFLICT (kind, recipient) DO UPDATE
		   SET window_started_at = CASE
		           WHEN now() >= w.window_started_at + make_interval(secs => $3)
		           THEN now() ELSE w.window_started_at END,
		       sent = CASE
		           WHEN now() >= w.window_started_at + make_interval(secs => $3)
		           THEN 1 ELSE w.sent + 1 END,
		       updated_at = now()
		 WHERE CASE
		           WHEN now() >= w.window_started_at + make_interval(secs => $3)
		           THEN 1 ELSE w.sent + 1 END <= $2`,
		recipient, limit.MaxPerWindow, windowSeconds, string(kind))
	if err != nil {
		return false, mapErr(err, "", "")
	}
	return tag.RowsAffected() > 0, nil
}

// mailWindowKind — вид письма в ключе окна частоты: словарь ограничения
// `invite_mail_windows_kind_check` (миграции `20260927190000`, `20261007150000`).
type mailWindowKind string

const (
	mailWindowInvite   mailWindowKind = "invite"
	mailWindowRecovery mailWindowKind = "recovery"
	// mailWindowEmailChange — письмо с кодом смены адреса на новый адрес
	// (kaname#635, Р6; миграция `20261007150000`).
	mailWindowEmailChange mailWindowKind = "email-change"
)

// AdvisoryXactLock takes pg_advisory_xact_lock(hashtext($1)) on THIS writer-tx.
// The key is passed as a bind parameter (hashtext maps it to the int4 lock key),
// so no identifier-splicing / injection surface. The lock is transaction-scoped
// and auto-releases at COMMIT/ROLLBACK — mirroring the reconcile-adapter's
// per-binding lock and the JWKS-rotate per-alg lock.
func (w *writeTx) AdvisoryXactLock(ctx context.Context, key string) error {
	if _, err := w.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, key); err != nil {
		return mapErr(err, "", "")
	}
	return nil
}

// Compile-time interface satisfaction guards.
var (
	_ kaname.Reader = (*readTx)(nil)
	_ kaname.Writer = (*writeTx)(nil)
)
