// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// usecase_test.go — unit-тесты use-case'ов UserTokenService на mock-портах.
// Зеркалит sa_keys usecase-тесты. Трассируются в account-tokens-tab-USR-*.
package user_tokens

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

// ---- Mocks ----

type stubUserClientRepo struct {
	inserted domain.UserOAuthClient
	getRow   domain.UserOAuthClient
	// getErr — «репозиторий говорит: строки нет». Отдельно от пустого getRow,
	// потому что пустая строка и отсутствие строки — разные состояния, и проба
	// отзыва различает их: отсутствие есть законный исход снятия.
	getErr    error
	listRows  []domain.UserOAuthClient
	deleted   bool
	accountID domain.AccountID
	// blocked — the user may not authenticate. blockedIDs narrows that to
	// specific ids so a test can block the token's OWNER without blocking the
	// caller who asked.
	blocked    bool
	blockedIDs map[domain.UserID]bool
	// insertErr — запись отвергнута хранилищем. Заведено пробой отказа учёта
	// (kacho#1191): решение о потолке принимает атомарный оператор вставки, поэтому
	// подать его в use-case можно только отказом самой записи.
	insertErr error
	// accountErr — хранилище НЕ ОТВЕТИЛО на резолв аккаунта. Отдельно от
	// `getErr`: там «строки нет» (ответ), здесь ответа нет вовсе, и разводить
	// эти два состояния — предмет пробы наблюдаемости (kacho#2507).
	accountErr error
	// readErr — хранилище НЕ ОТВЕТИЛО на синхронной сверке существования
	// удостоверения (CVR-12). Отдельно от `getErr`: там ответ «строки нет»,
	// здесь ответа нет, и неполученный ответ не есть «нет».
	readErr error
	// accountCalls — сколько раз глагол спросил хранилище об аккаунте. Отказ
	// посадки обязан стоять ДО всякого чтения (CVR-21), и это наблюдается
	// только счётом обращений.
	accountCalls int
}

// ExistsOwnedByID — дублёр воспроизводит предикат НАСТОЯЩЕГО чтения: строка
// «есть» только при совпадении И идентификатора, И владельца — тот же
// предикат, что у оператора снятия ниже. Чужая строка отсюда неотличима от
// отсутствующей by construction.
func (s *stubUserClientRepo) ExistsOwnedByID(ctx context.Context, ownerID domain.UserID, id domain.UserOAuthClientID) (bool, error) {
	if s.readErr != nil {
		return false, s.readErr
	}
	return s.getErr == nil && s.getRow.ID == id && s.getRow.UserID == ownerID, nil
}

// AccountForUser — резолвер account'а User (порт UserClientRepo). Дефолт —
// фиксированный account; тесты account_id-стемпинга подставляют свой.
func (s *stubUserClientRepo) AccountForUser(ctx context.Context, id domain.UserID) (domain.AccountID, bool, error) {
	s.accountCalls++
	if s.accountErr != nil {
		return "", false, s.accountErr
	}
	may := !s.blocked
	if s.blockedIDs != nil {
		may = !s.blockedIDs[id]
	}
	if s.accountID != "" {
		return s.accountID, may, nil
	}
	return "acc00000000000000001", may, nil
}

func (s *stubUserClientRepo) InsertForActiveOwner(ctx context.Context, tx service.Tx, _ operations.Principal, c domain.UserOAuthClient) (domain.UserOAuthClient, error) {
	if s.insertErr != nil {
		return domain.UserOAuthClient{}, s.insertErr
	}
	s.inserted = c
	c.CreatedAt = time.Now().UTC()
	return c, nil
}

// DeleteOwnedByID — дублёр воспроизводит предикат НАСТОЯЩЕГО оператора: строка
// снимается, только если совпали И идентификатор, И владелец. Дублёр, снимающий
// по одному идентификатору, был бы снисходительнее продукта и сделал бы
// невидимым ровно тот дефект, ради которого написаны пробы отзыва.
func (s *stubUserClientRepo) DeleteOwnedByID(ctx context.Context, tx service.Tx, ownerID domain.UserID, id domain.UserOAuthClientID) (domain.UserOAuthClient, time.Time, bool, error) {
	if s.getErr != nil || s.getRow.ID != id || s.getRow.UserID != ownerID {
		return domain.UserOAuthClient{}, time.Time{}, false, nil
	}
	s.deleted = true
	return s.getRow, stubRevokeRecordedAt, true, nil
}
func (s *stubUserClientRepo) List(ctx context.Context, userID domain.UserID, pageToken string, pageSize int32) ([]domain.UserOAuthClient, string, error) {
	return s.listRows, "", nil
}

var stubRevokeRecordedAt = time.Date(2026, time.January, 2, 3, 4, 5, 987654000, time.UTC)

type stubTx struct{}

func (s *stubTx) Begin(ctx context.Context) (service.Tx, error) { return noopTx{}, nil }

type noopTx struct{}

func (noopTx) Commit(ctx context.Context) error   { return nil }
func (noopTx) Rollback(ctx context.Context) error { return nil }

// stubAudit — захватывает эмитированные audit-события.
type stubAudit struct {
	events []service.AuditEvent
}

func (a *stubAudit) EmitTx(ctx context.Context, tx service.Tx, ev service.AuditEvent) error {
	a.events = append(a.events, ev)
	return nil
}

// stubOpsRepo — in-memory operations.Repo.
type stubOpsRepo struct {
	mu       sync.Mutex
	done     bool
	created  bool
	lastResp *anypb.Any
	lastErr  *rpcstatus.Status
}

func (s *stubOpsRepo) Create(ctx context.Context, op operations.Operation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created = true
	return nil
}
func (s *stubOpsRepo) CreateWithPrincipal(ctx context.Context, op operations.Operation, p operations.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created = true
	return nil
}
func (s *stubOpsRepo) Get(ctx context.Context, id string) (*operations.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &operations.Operation{ID: id, Done: s.done}, nil
}
func (s *stubOpsRepo) List(ctx context.Context, f operations.ListFilter) ([]operations.Operation, string, error) {
	return nil, "", nil
}
func (s *stubOpsRepo) MarkDone(ctx context.Context, id string, response *anypb.Any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = true
	s.lastResp = response
	return nil
}
func (s *stubOpsRepo) MarkError(ctx context.Context, id string, st *rpcstatus.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = true
	s.lastErr = st
	return nil
}
func (s *stubOpsRepo) Cancel(ctx context.Context, id string) error { return nil }

func waitForOp(t *testing.T, ops *stubOpsRepo) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ops.mu.Lock()
		done := ops.done
		ops.mu.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("operation did not complete in time")
}

// panicRedactor / errRedactor — зеркало sa_keys redaction-тестов.
type panicRedactor struct{}

func (panicRedactor) RedactResponseField(context.Context, string, []string) error {
	panic("redactor boom")
}

type errRedactor struct{ err error }

func (e errRedactor) RedactResponseField(context.Context, string, []string) error {
	return e.err
}

// ---- Tests ----

// TestIssue_HappyPath (USR-01): Execute → Operation; response несёт одноразовый
// private_key_pem + client_id + key_id + algorithm=ES256 + token{uoc…}.
//
// Форма регистрации у внешнего поставщика здесь больше не утверждается: её нет
// (kacho#1121). Что удостоверение годно к предъявлению НАШЕМУ издателю, утверждают
// пробы `usecase_one_client_name_test.go` и интеграционная проба реестра.
func TestIssue_HappyPath(t *testing.T) {
	repo := &stubUserClientRepo{}
	ops := &stubOpsRepo{}
	uc := NewIssueUserTokenUseCase(repo, &stubTx{}, ops).WithIssuanceClock(momentclock.Func(time.Now)).WithOwnIssuance()

	op, err := uc.Execute(context.Background(), IssueInput{
		UserID:          "usr00000000000000001",
		Description:     "laptop CLI",
		TTLSeconds:      7776000,
		CreatedByUserID: "usr00000000000000001",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if op == nil {
		t.Fatal("nil operation")
	}
	waitForOp(t, ops)
	if ops.lastErr != nil {
		t.Fatalf("worker error: %v", ops.lastErr)
	}

	var resp iamv1.IssueUserTokenResponse
	if err := ops.lastResp.UnmarshalTo(&resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.GetPrivateKeyPem() == "" {
		t.Error("private_key_pem must be present exactly once in the Issue response")
	}
	if resp.GetClientId() == "" {
		t.Error("client_id must be present")
	}
	if resp.GetAlgorithm() != "ES256" {
		t.Errorf("algorithm = %q, want ES256", resp.GetAlgorithm())
	}
	tok := resp.GetToken()
	if tok == nil || tok.GetId() == "" || tok.GetId()[:3] != "uoc" {
		t.Errorf("token.id = %q, want uoc prefix", tok.GetId())
	}
	if tok.GetUserId() != "usr00000000000000001" {
		t.Errorf("token.user_id = %q", tok.GetUserId())
	}
	if resp.GetKeyId() != tok.GetId() {
		t.Errorf("key_id %q != token.id %q (kid == uoc id)", resp.GetKeyId(), tok.GetId())
	}
	if tok.GetKeyAlgorithm() != "ES256" {
		t.Errorf("token.key_algorithm = %q", tok.GetKeyAlgorithm())
	}
	// Открытая половина ключа осталась у нас — по ней проверяется подпись
	// утверждения на пути выдачи токена.
	if repo.inserted.PublicKeyPEM == "" {
		t.Error("строка удостоверения обязана нести открытый ключ")
	}
}

// TestIssue_ValidationErrors (USR-06/07): sync InvalidArgument до создания Operation.
func TestIssue_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		in   IssueInput
	}{
		{"malformed user id", IssueInput{UserID: "not-a-user", CreatedByUserID: "usr00000000000000001"}},
		{"empty created_by", IssueInput{UserID: "usr00000000000000001"}},
		{"negative ttl", IssueInput{UserID: "usr00000000000000001", CreatedByUserID: "usr00000000000000001", TTLSeconds: -1}},
		{"description too long", IssueInput{UserID: "usr00000000000000001", CreatedByUserID: "usr00000000000000001", Description: longStr(257)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uc := NewIssueUserTokenUseCase(&stubUserClientRepo{}, &stubTx{}, &stubOpsRepo{}).WithIssuanceClock(momentclock.Func(time.Now)).WithOwnIssuance()
			_, err := uc.Execute(context.Background(), tc.in)
			if grpcstatus.Code(err) != codes.InvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument", grpcstatus.Code(err))
			}
		})
	}
}

// TestIssue_AuditNoSecret (USR-05/SEC-01): audit-событие issued эмитится без
// секретного материала.
func TestIssue_AuditNoSecret(t *testing.T) {
	repo := &stubUserClientRepo{}
	ops := &stubOpsRepo{}
	audit := &stubAudit{}
	uc := NewIssueUserTokenUseCase(repo, &stubTx{}, ops).WithIssuanceClock(momentclock.Func(time.Now)).WithOwnIssuance().WithAuditEmitter(audit)

	_, err := uc.Execute(context.Background(), IssueInput{
		UserID: "usr00000000000000001", CreatedByUserID: "usr00000000000000001", Description: "cli",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	waitForOp(t, ops)
	if len(audit.events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(audit.events))
	}
	ev := audit.events[0]
	if ev.EventType != "iam.user_token.issued" {
		t.Errorf("event type = %q", ev.EventType)
	}
	for k, v := range ev.Payload {
		if s, ok := v.(string); ok {
			if k == "private_key_pem" || k == "client_secret" {
				t.Errorf("audit payload must never carry secret field %q", k)
			}
			_ = s
		}
	}
	if _, hasTok := ev.Payload["token_id"]; !hasTok {
		t.Error("audit payload must carry token_id")
	}
}

// TestRevoke_CrossUserIsolation (USR-08, CVR-04): токен другого user НЕ
// снимается, и исход — синхронный `NOT_FOUND`, побайтово равный отказу по
// несуществующему (приёмка credential-verbs-refusal-outcomes.md, Р1, Р2). Что
// все безрезультатные исходы НЕРАЗЛИЧИМЫ, утверждает соседняя проба
// TestRevoke_RepeatAbsentAndForeignShareOneOutcome; здесь — что чужая строка
// переживает вызов и операции не заведено.
func TestRevoke_CrossUserIsolation(t *testing.T) {
	repo := &stubUserClientRepo{
		getRow: domain.UserOAuthClient{
			// Вид ЗАПИСЫВАЕТСЯ каждым писателем (kacho#1142): закрытый
			// словарь таблицы отвергает строку, вида не назвавшую.
			CredentialKind: domain.CredentialKindKeypair,
			ID:             "uoc00000000000000001",
			UserID:         "usr00000000000000002", // принадлежит другому user
		},
	}
	ops := &stubOpsRepo{}
	uc := NewRevokeUserTokenUseCase(repo, &stubTx{}, ops)

	op, err := uc.Execute(context.Background(), RevokeInput{
		UserID: "usr00000000000000001", TokenID: "uoc00000000000000001",
	})
	if grpcstatus.Code(err) != codes.NotFound {
		t.Fatalf("отзыв чужого токена: ожидался синхронный NOT_FOUND, получено op=%v err=%v", op, err)
	}
	if got := grpcstatus.Convert(err).Message(); got != "UserToken uoc00000000000000001 not found" {
		t.Errorf("текст отказа %q", got)
	}
	if ops.created {
		t.Error("отказ синхронный: операция не заводится")
	}
	if repo.deleted {
		t.Error("cross-user revoke must NOT delete the row")
	}
}

// TestRevoke_HappyPath (USR-04): удаляет строку, response несёт
// token_id + revoked_at.
func TestRevoke_HappyPath(t *testing.T) {
	repo := &stubUserClientRepo{
		getRow: domain.UserOAuthClient{
			// Вид ЗАПИСЫВАЕТСЯ каждым писателем (kacho#1142): закрытый
			// словарь таблицы отвергает строку, вида не назвавшую.
			CredentialKind: domain.CredentialKindKeypair,
			ID:             "uoc00000000000000009",
			UserID:         "usr00000000000000001",
		},
	}
	ops := &stubOpsRepo{}
	uc := NewRevokeUserTokenUseCase(repo, &stubTx{}, ops)

	_, err := uc.Execute(context.Background(), RevokeInput{
		UserID: "usr00000000000000001", TokenID: "uoc00000000000000009",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	waitForOp(t, ops)
	if ops.lastErr != nil {
		t.Fatalf("worker error: %v", ops.lastErr)
	}
	if !repo.deleted {
		t.Error("row must be deleted")
	}
	var resp iamv1.RevokeUserTokenResponse
	if err := ops.lastResp.UnmarshalTo(&resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.GetTokenId() != "uoc00000000000000009" {
		t.Errorf("token_id = %q", resp.GetTokenId())
	}
	if resp.GetRevokedAt() == nil {
		t.Error("revoked_at must be set")
	}
}

// TestList (USR-03): sync read проксирует строки репо.
func TestList(t *testing.T) {
	repo := &stubUserClientRepo{listRows: []domain.UserOAuthClient{
		{ID: "uoc00000000000000001", UserID: "usr00000000000000001"},
		{ID: "uoc00000000000000002", UserID: "usr00000000000000001"},
	}}
	uc := NewListUserTokensUseCase(repo)
	rows, _, err := uc.Execute(context.Background(), ListInput{UserID: "usr00000000000000001"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
}

// TestScheduleSecretRedact_PanicDoesNotCrashProcess — паника в detached
// redaction-goroutine ловится recover-guard'ом (IAM на critical path каждого Check).
func TestScheduleSecretRedact_PanicDoesNotCrashProcess(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	uc := &IssueUserTokenUseCase{opsRepo: &stubOpsRepo{done: true}, redactor: panicRedactor{}, logger: logger}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("redaction panic escaped: %v", r)
		}
	}()
	uc.scheduleSecretRedact(context.Background(), "iop_x")
	if !bytes.Contains(buf.Bytes(), []byte("redaction")) {
		t.Error("recovered panic must be logged")
	}
}

// TestScheduleSecretRedact_ErrorIsLogged — провал RedactResponseField логируется на
// Error (застрявший plaintext секрет обязан быть обнаружим).
func TestScheduleSecretRedact_ErrorIsLogged(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	uc := &IssueUserTokenUseCase{opsRepo: &stubOpsRepo{done: true}, redactor: errRedactor{err: errors.New("update failed")}, logger: logger}
	uc.scheduleSecretRedact(context.Background(), "iop_x")
	if !bytes.Contains(buf.Bytes(), []byte("redaction failed")) {
		t.Error("redaction error must be logged on Error, not silently discarded")
	}
}

func longStr(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}
