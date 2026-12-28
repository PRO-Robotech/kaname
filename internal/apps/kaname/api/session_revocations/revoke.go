// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// revoke.go — RevokeUseCase: record a session revocation.
//
// Writes one session_revocations row via the existing SessionRevocationsWriter
// adapter (RevokeWithAdmin → ON CONFLICT (token_jti) DO UPDATE — idempotent,
// ban #10 within-DB invariant on the table PK) and returns a synchronous
// Operation (done=true). No async worker is needed: the write is a single fast
// upsert and the LISTEN/NOTIFY fan-out to api-gateway pods is driven by the
// table trigger, not by an LRO worker.
//
// The Operation row is PERSISTED before the mutation and completed after it
// (same shape as InternalClusterService.GrantAdmin/RevokeAdmin). It used to be
// constructed in memory, stamped done=true and returned without ever touching
// the operations table: the id the caller was handed answered NotFound forever,
// the revocation appeared in no operation list and in no audit of operations,
// and `done=true` described nothing that had been written down.
package session_revocations

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
)

// DefaultRevocationTTL — fallback retention when the caller omits ttl_expires_at.
// Must be ≥ the token's exp so the cache stays authoritative for the token's
// lifetime; 30d mirrors the proto docstring + the api-gateway logout handler.
//
// Экспортирована с задачи kacho#1292: она — слагаемое ПОТОЛКА (ниже), и потолок
// проверяется пробой. Копия величины в пробе разошлась бы с продуктом молча.
//
// Названное и НЕ решённое здесь: 30 сут против потолка срока токена
// `MaxTokenTTL` в 30 мин — расхождение в 1440 раз, то есть строка держится на
// три порядка дольше, чем может жить токен, который она отвергает. Это не
// предмет уборки, а вопрос о том, какие токены адресует отзыв по `jti`;
// заведён задачей-преемником (§9 приёмки). Здесь важно лишь то, что величина
// ОБЪЯВЛЕНА и КОНЕЧНА.
const DefaultRevocationTTL = 30 * 24 * time.Hour

// MaxRevocationTTL — потолок срока строки отзыва.
//
// # Зачем потолок вообще
//
// Уборка НЕ ограничивает рост, пока срок строки называет вызывающий и потолка у
// него нет: строка с далёким горизонтом не удовлетворяет порогу
// `ttl_expires_at <= now()` НИКОГДА и переживает всякий проход при любом выборе
// интервала. Поверхность здесь Internal, но темп всё равно задаёт не iam.
//
// # Почему величина ВЫЧИСЛЯЕТСЯ, а не выбирается
//
// Новое число пришлось бы выбирать, а выбирать не из чего: контракт говорит
// «should be ≥ original token's exp», а `exp` вызывающий не присылает. Поэтому
// потолок — объявленный срок хранения продукта плюс допуск на расхождение
// часов. Вызывающий вправе УКОРОТИТЬ срок, но не удлинить его сверх того, что
// продукт объявил своим.
//
// # Слагаемое ClockSkew — не украшение
//
// Единственный вызывающий дерева (выход с края) присылает ровно
// `DefaultRevocationTTL`, но ЧАСАМИ КРАЯ. Потолок, вычисленный часами iam без
// запаса, отверг бы этот запрос всякий раз, когда часы края идут вперёд хоть на
// миллисекунду, — и отверг бы ТИХО: край логирует отказ предупреждением,
// отвечает 200 и кладёт текст в поле, у которого во всём дереве один писатель и
// ни одного читателя. Дефект был бы строго хуже того, который чинится: рост
// ограничен, отзыв не работает, следа нет.
const MaxRevocationTTL = DefaultRevocationTTL + tokenpolicy.ClockSkew

// sessionRevocationWriter — narrow write port. Implemented
// by *repo/kaname/pg.SessionRevocationsAdapter, the same adapter the IsRevoked
// and ListByUser readers go through, so writer and reader share one table.
//
// Both methods are the tx-scoped *Tx variants — they commit the
// revocation AND the durable audit_outbox compliance row in ONE transaction
// (commit-together-or-rollback-together, запрет #10). Each owns its audit
// taxonomy value (always the same one, so it is not threaded through the
// port):
//
//   - RevokeTx              — per-jti session_revocations row (single-token logout)
//   - iam.session.revoked audit row, atomically.
//   - RevokeAllUserTokensTx — per-user revoke-all cutoff (user_token_revocations)
//   - iam.session.all_revoked audit row, atomically.
//
// Вид записи двери отзыва-всех прежде приходил параметром: дверь делил с этим
// глаголом принудительный выход на посадке `external`, и его запись ложилась
// без исхода снятия. Посадка снята (kaname#363), и параметр снят вслед за ней
// (kaname#380): запись принудительного выхода кладёт транзакция снятия.
type sessionRevocationWriter interface {
	RevokeTx(ctx context.Context, rev domain.SessionRevocation, revokedBy domain.UserID) (domain.SessionRevocation, error)
	RevokeAllUserTokensTx(ctx context.Context, userID domain.UserID, revokeBefore time.Time, reason string, revokedBy domain.UserID) error
}

// ErrRevocationUnconfirmed leaves both the receipt and any cutoff intact
// when a primary read cannot yet prove the outcome of COMMIT.
var ErrRevocationUnconfirmed = errors.New("session revocation outcome unconfirmed")

type revocationAdmission interface {
	AdmitRevocation(context.Context, operations.Operation, *domain.UserTokenRevocation, *domain.SessionRevocation, domain.UserID) error
}

type revocationExecution interface {
	ExecuteRevocation(context.Context, string, *domain.UserTokenRevocation, *domain.SessionRevocation, domain.UserID) (*anypb.Any, *anypb.Any, error)
}

type revocationFailureConfirmation interface {
	ConfirmRevocationFailure(context.Context, *rpcstatus.Status) error
}

// operationRepo — Operation-порт Revoke. Шире operations.Repo ровно на
// MetadataFinalizer, и это не удобство: `RevokeMetadata.revoked_count` знает
// только состоявшаяся запись (сколько ветвей реально отработало), а саму
// op-строку обязано создавать ДО мутации — иначе сбой Create оставит
// закоммиченную ревокацию без pollable операции. `MarkDone` третьим параметром
// берёт RESPONSE и metadata не трогает, то есть досчитать ею объявленное поле
// нельзя.
//
// Порт объявлен здесь, а не подменён type-assert'ом в рантайме, чтобы
// composition root не мог собраться с репозиторием, который эту запись не
// умеет: operations.NewRepo возвращает FullRepo, и несоответствие поймает
// компилятор.
type operationRepo interface {
	operations.Repo
	operations.MetadataFinalizer
}

// RevokeInput — transport-agnostic input the handler passes to the use-case.
type RevokeInput struct {
	TokenJTI            string
	UserID              string
	Reason              string
	TTLExpiresAt        *timestamppb.Timestamp
	RevokeAllUserTokens bool

	// RevokedBy — admin/actor who triggered the revocation (audit). "" for
	// user-self logout / system paths.
	RevokedBy string
}

// RevokeUseCase — orchestrates the single-row revocation write + Operation.
type RevokeUseCase struct {
	writer  sessionRevocationWriter
	opsRepo operationRepo
	// now — часы процесса для записи отзыва ОДНОГО носителя (момент записи и
	// её срок): с отсечкой отзыва-всех эта запись не сравнивается.
	now func() time.Time
	// cutoffClock — ОБЩИЙ для всех реплик источник момента отсечки отзыва-всех
	// (kaname#589). Не подан — отзыв-всех отказывает, а не берёт часы процесса.
	cutoffClock revocationpolicy.Clock
}

// NewRevokeUseCase — constructor. writer may be nil; the handler guards against
// a nil writer (fail-closed Unavailable) before calling Execute.
//
// opsRepo is a REQUIRED constructor parameter rather than a With…-option: an
// operation id that names no row is precisely the defect this use-case was
// fixed for, so a wiring omission must not be able to reintroduce it silently.
// A nil repo still fails closed at Execute (Unavailable) — the caller is told
// the mutation did not happen instead of receiving an unqueryable id.
//
// cutoffClock is REQUIRED for the same reason (kaname#589): the revoke-all
// cutoff is compared with moments other replicas stamp, so it must come from
// the one source they share. A nil clock fails the revoke-all branch closed at
// Execute with a fixed text, BEFORE the operation row exists.
func NewRevokeUseCase(writer sessionRevocationWriter, opsRepo operationRepo, cutoffClock revocationpolicy.Clock) *RevokeUseCase {
	return &RevokeUseCase{writer: writer, opsRepo: opsRepo, now: time.Now, cutoffClock: cutoffClock}
}

// Execute validates, writes the revocation(s), and returns a done Operation.
//
//   - revoke_all_user_tokens=true → write a per-user revoke-all cutoff
//     (revoke_before = the shared clock's moment, kaname#589). This denies ALL the user's currently-live tokens at
//     refresh (the refresh-hook compares the token's session auth_time against
//     the cutoff). Previously the flag was silently ignored and one empty-jti
//     row was written (revoked_count=0) → a no-op reported as success.
//   - a per-jti token revoke (token_jti set) → write the single
//     session_revocations row, as before. Both may be set together.
func (uc *RevokeUseCase) Execute(ctx context.Context, in RevokeInput) (*operationpb.Operation, error) {
	if uc.writer == nil {
		// Defensive: an unwired writer must fail closed, never panic.
		return nil, status.Error(codes.Unavailable, "session revocation writer not configured")
	}
	if uc.opsRepo == nil {
		// Same fail-closed reasoning: without somewhere to persist the operation
		// the caller would get an id that answers NotFound forever. Refusing is
		// the honest answer.
		return nil, status.Error(codes.Unavailable, "operation repository not configured")
	}
	now := uc.now().UTC()
	revokedBy := domain.UserID(in.RevokedBy)

	reason := in.Reason
	if reason == "" {
		if in.RevokeAllUserTokens {
			reason = "admin-revoke"
		} else {
			reason = "user-logout"
		}
	}

	// ── Sync validation, BEFORE the operation row exists ────────────────────
	// A request that cannot be executed must be refused synchronously and leave
	// no trace, exactly as every other mutation in this service does.
	var marker *domain.UserTokenRevocation
	if in.RevokeAllUserTokens {
		// Момент отсечки — из общего источника, до записи операции: глагол,
		// которому не поставить момент, не оставляет следа (kaname#589).
		cutoff, err := revocationpolicy.Moment(ctx, uc.cutoffClock)
		if err != nil {
			slog.ErrorContext(ctx, "session Revoke: revoke-all cutoff moment unavailable",
				"step", "cutoff-moment", "class", revocationpolicy.MomentFailureClass(err))
			return nil, status.Error(codes.Unavailable, shared.MomentUnavailableMessage)
		}
		m := domain.UserTokenRevocation{
			UserID:       domain.UserID(in.UserID),
			RevokeBefore: cutoff,
			Reason:       reason,
		}
		if err := m.Validate(); err != nil {
			return nil, shared.InvalidArg("user_token_revocation", err.Error())
		}
		marker = &m
	}

	var rev *domain.SessionRevocation
	if in.TokenJTI != "" {
		// Первая запись использует допустимый срок из запроса. Повторная
		// запись сохраняет максимум текущего и запрошенного сроков в БД.
		//
		// Здесь стояло `if t.After(now) { ttl = t }`: момент в прошлом молча
		// выбрасывался, подставлялось умолчание, и вызывающий получал успех,
		// будучи уверен, что его величина применена. Проверка на этот случай
		// уже существовала и была НЕДОСТИЖИМА — `domain.SessionRevocation.
		// Validate` отвергает `ttl_expires_at <= revoked_at` каноничным
		// текстом, но до неё значение уже заменялось. Подстановка снята:
		// значение уходит в Validate, и отказ производит существующее правило.
		ttl := now.Add(DefaultRevocationTTL)
		if in.TTLExpiresAt != nil {
			ttl = in.TTLExpiresAt.AsTime().UTC()
			if ceiling := now.Add(MaxRevocationTTL); ttl.After(ceiling) {
				return nil, shared.InvalidArg("ttl_expires_at", fmt.Sprintf(
					"Illegal argument ttl_expires_at: must be at most %s from now (%s); "+
						"a row the sweep can never reach is not retention, it is unbounded growth",
					MaxRevocationTTL, ceiling.Format(time.RFC3339)))
			}
		}
		r := domain.SessionRevocation{
			TokenJTI:     in.TokenJTI,
			RevokedAt:    now,
			Reason:       reason,
			UserID:       domain.UserID(in.UserID),
			TTLExpiresAt: ttl,
		}
		if err := r.Validate(); err != nil {
			return nil, shared.InvalidArg("session_revocation", err.Error())
		}
		rev = &r
	}

	// ── Persist the Operation (done=false) BEFORE the mutation ──────────────
	// revoked_count is not knowable yet (it counts the branches that actually
	// commit), so the initial metadata carries only user_id; the full metadata
	// and the declared response are written by the terminal transition below.
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Revoke session for user %s", in.UserID),
		&iamv1.RevokeMetadata{UserId: in.UserID},
	)
	if err != nil {
		return nil, fmt.Errorf("build revoke operation: %w", err)
	}
	if _, protected := uc.opsRepo.(shared.OperationExecutor); protected {
		admissions, admitted := uc.opsRepo.(revocationAdmission)
		writer, capable := uc.writer.(revocationExecution)
		if !admitted || !capable {
			return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
		}
		if err := admissions.AdmitRevocation(ctx, op, marker, rev, revokedBy); err != nil {
			return nil, shared.MapRepoErr(err)
		}
		current, stop, err := shared.StartOperation(ctx, uc.opsRepo, op.ID)
		if err != nil {
			return nil, err
		}
		defer stop()
		meta, resp, err := writer.ExecuteRevocation(current, op.ID, marker, rev, revokedBy)
		if errors.Is(err, ErrRevocationUnconfirmed) {
			return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
		}
		if err != nil {
			// Preserve the original execution identity while recording
			// the refusal even if the caller disconnected after rollback.
			terminal, cancel := context.WithTimeout(context.WithoutCancel(current), 5*time.Second)
			defer cancel()
			return nil, uc.failOperation(terminal, op.ID, err)
		}
		op.Done, op.Metadata, op.Response = true, meta, resp
		return shared.OperationToProto(&op), nil
	}
	// Adapters that own their own operation lifecycle have no execution lease.
	if err := uc.opsRepo.Create(ctx, op); err != nil {
		return nil, fmt.Errorf("persist operation: %w", err)
	}

	// ── Mutate ──────────────────────────────────────────────────────────────
	revokedCount := int32(0)

	// User-level revoke-all cutoff — the gate its readers enforce against the
	// token's session authentication instant.
	if marker != nil {
		if err := uc.writer.RevokeAllUserTokensTx(ctx, marker.UserID, marker.RevokeBefore, marker.Reason, revokedBy); err != nil {
			return nil, uc.failOperation(ctx, op.ID, err)
		}
		// A user-level revoke-all is a real, non-no-op revocation. Report ≥1 so
		// the metadata reflects reality (not the inert 0-with-success).
		revokedCount++
	}

	// Per-jti revoke — single-token logout path.
	if rev != nil {
		recorded, err := uc.writer.RevokeTx(ctx, *rev, revokedBy)
		if err != nil {
			return nil, uc.failOperation(ctx, op.ID, err)
		}
		rev = &recorded
		revokedCount++
	}

	// ── Complete the Operation: done=true, full metadata + declared response ─
	meta, resp, merr := RevokeOperationPayload(in.UserID, revokedCount, rev, marker)
	if merr != nil {
		return nil, merr
	}
	if err := uc.opsRepo.MarkDoneWithMetadata(ctx, op.ID, meta, resp); err != nil {
		// Non-fatal for the caller: the revocation committed and the operation
		// row exists, so a poll answers (done=false) and never NotFound. It is
		// NOT self-healing — no reconciler arm knows how to finish a session
		// revocation — so this is logged loudly, never swallowed (CWE-390).
		slog.ErrorContext(ctx, "session Revoke: operation complete failed",
			"operation_id", op.ID, "err", err.Error())
	}
	op.Done = true
	op.Metadata = meta
	op.Response = resp

	return shared.OperationToProto(&op), nil
}

// failOperation records the terminal failure on the already-persisted row.
// An execution that lost the terminal write reply needs positive proof of
// the partial result before reporting a final refusal.
func (uc *RevokeUseCase) failOperation(ctx context.Context, opID string, cause error) error {
	gerr := shared.MapRepoErr(cause)
	failure := status.Convert(gerr).Proto()
	err := uc.opsRepo.MarkError(ctx, opID, failure)
	if err == nil {
		return gerr
	}
	slog.ErrorContext(ctx, "session Revoke: operation error-mark failed",
		"operation_id", opID, "err", err.Error())
	execution, active := shared.OperationExecutionFromContext(ctx)
	if !active {
		return gerr
	}
	if confirmation, ok := execution.(revocationFailureConfirmation); ok {
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if confirmation.ConfirmRevocationFailure(check, failure) == nil {
			return gerr
		}
	}
	return status.Error(codes.Unavailable, shared.UnavailableMessage)
}

// RevokeOperationPayload — the terminal (metadata, response) pair declared by
// `InternalSessionRevocationsService.Revoke` (metadata: RevokeMetadata,
// response: SessionRevocation).
//
// The declared response names the revocation that was recorded. On the per-jti
// path that is the row itself. On the bulk path there is no single token — the
// cutoff is user-level — so the response carries the user, the cutoff instant
// and the reason with an EMPTY token_jti, which is what was actually written.
// Leaving the response unset there would make the bulk revoke-all the one
// mutation in this service whose operation says nothing about its subject.
func RevokeOperationPayload(
	userID string,
	revokedCount int32,
	rev *domain.SessionRevocation,
	marker *domain.UserTokenRevocation,
) (meta, resp *anypb.Any, err error) {
	meta, err = anypb.New(&iamv1.RevokeMetadata{
		RevokedCount: revokedCount,
		UserId:       userID,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal revoke metadata: %w", err)
	}

	recorded := domain.SessionRevocation{}
	switch {
	case rev != nil:
		recorded = *rev
	case marker != nil:
		recorded = domain.SessionRevocation{
			UserID:    marker.UserID,
			RevokedAt: marker.RevokeBefore,
			Reason:    marker.Reason,
		}
	}
	resp, err = anypb.New(toProto(recorded))
	if err != nil {
		return nil, nil, fmt.Errorf("marshal revoke response: %w", err)
	}
	return meta, resp, nil
}
