// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// usecase_federated_test.go — federation IN: unit tests for the
// federated IssueSAKeyUseCase path, and the unit doubles the package shares.
//
// The federated key carries no key material of its own: the external issuer's
// key sits in OUR list of trusted issuers, written in the same tx as the row.
// These tests assert the observable — the row, the response, the refusal —
// and not calls made to anyone: the issuance calls nobody outside the service.
package sa_keys

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ---- Mocks ----

type stubSAClientRepo struct {
	inserted    domain.ServiceAccountOAuthClient
	insertOK    bool
	accountID   domain.AccountID
	ownerUserID domain.UserID
	getRow      domain.ServiceAccountOAuthClient
	// getErr — "the repo says: no such row". Kept apart from an empty getRow
	// because an empty row and an absent row are different states, and the
	// revoke probe tells them apart: absence is a legal removal outcome.
	getErr error
	// deleted — дублёр обязан ОТМЕЧАТЬ снятие: без этого проба скрытия
	// существования не отличила бы «чужую строку не тронули» от «дублёр
	// снисходительнее продукта и не трогает ничего никогда».
	deleted bool
	// disabled — the owning account may not authenticate.
	disabled bool
	// accountErr — хранилище НЕ ОТВЕТИЛО на резолв аккаунта. Отдельно от
	// `getErr`: там «строки нет» (ответ), здесь ответа нет вовсе, и разводить
	// эти два состояния — предмет пробы наблюдаемости (kacho#2507).
	accountErr error
	// readErr — хранилище НЕ ОТВЕТИЛО на синхронной сверке существования ключа
	// (CVR-12). Отдельно от `getErr`: там ответ «строки нет», здесь ответа нет.
	readErr error
}

// ExistsOwnedByID — дублёр воспроизводит предикат НАСТОЯЩЕГО чтения: ключ
// «есть» только при совпадении И идентификатора, И учётки-владельца — тот же
// предикат, что у оператора снятия.
func (s *stubSAClientRepo) ExistsOwnedByID(ctx context.Context, ownerID domain.ServiceAccountID, id domain.SAOAuthClientID) (bool, error) {
	if s.readErr != nil {
		return false, s.readErr
	}
	return s.getErr == nil && s.getRow.ID == id && s.getRow.SvaID == ownerID, nil
}

func (s *stubSAClientRepo) Insert(ctx context.Context, tx service.Tx, c domain.ServiceAccountOAuthClient) (domain.ServiceAccountOAuthClient, error) {
	s.inserted = c
	s.insertOK = true
	c.CreatedAt = time.Now().UTC()
	return c, nil
}

// DeleteOwnedByID — the double reproduces the REAL statement's predicate: the
// row goes only when BOTH the id and the owner match. A double that removes on
// the id alone would be more permissive than the product and would hide exactly
// the defect the revoke probes are written for.
func (s *stubSAClientRepo) DeleteOwnedByID(ctx context.Context, tx service.Tx, ownerID domain.ServiceAccountID, id domain.SAOAuthClientID) (domain.ServiceAccountOAuthClient, time.Time, bool, error) {
	if s.getErr != nil || s.getRow.ID != id || s.getRow.SvaID != ownerID {
		return domain.ServiceAccountOAuthClient{}, time.Time{}, false, nil
	}
	s.deleted = true
	return s.getRow, stubRevokeRecordedAt, true, nil
}
func (s *stubSAClientRepo) List(ctx context.Context, svaID domain.ServiceAccountID, pageToken string, pageSize int32) ([]domain.ServiceAccountOAuthClient, string, error) {
	return nil, "", nil
}

var stubRevokeRecordedAt = time.Date(2026, time.January, 2, 3, 4, 5, 987654000, time.UTC)

type stubTx struct{}

func (s *stubTx) Begin(ctx context.Context) (service.Tx, error) { return noopTx{}, nil }

// noopTx implements the opaque service.Tx (Commit/Rollback only); the repo stub
// above ignores the tx and never issues SQL, so no driver methods are needed.
type noopTx struct{}

func (noopTx) Commit(ctx context.Context) error   { return nil }
func (noopTx) Rollback(ctx context.Context) error { return nil }

// stubOpsRepo — in-memory operations.Repo.
type stubOpsRepo struct {
	mu       sync.Mutex
	created  bool
	done     bool
	lastResp *anypb.Any
	lastErr  *status.Status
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
func (s *stubOpsRepo) MarkError(ctx context.Context, id string, st *status.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = true
	s.lastErr = st
	return nil
}
func (s *stubOpsRepo) Cancel(ctx context.Context, id string) error { return nil }

// waitForOp polls until MarkDone has fired. `operations.Run` is async — it
// spawns a goroutine that invokes the use-case function and then MarkDone.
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
	t.Fatalf("operation never marked done")
}

// newOwnIssueUC — выдача на посадке с токен-эндпоинтом платформы: ключевая пара
// и федеративный ключ выдаются. Писатель перечня доверенных издателей провязан,
// как в композиционном корне.
func newOwnIssueUC(repo SAClientRepo, ops *stubOpsRepo) *IssueSAKeyUseCase {
	return NewIssueSAKeyUseCase(repo, &stubTx{}, ops).
		WithTrustedIssuerWriter(&fakeTrustedIssuers{}).
		WithOwnIssuance()
}

// anyUnmarshalTo decodes an Any value into m, ignoring the TypeUrl since the
// caller knows the target type. Stub-test convenience — production code uses
// anypb.UnmarshalTo with the proper type registry.
func anyUnmarshalTo(a *anypb.Any, m proto.Message) error {
	if a == nil {
		return errors.New("nil any")
	}
	return proto.Unmarshal(a.GetValue(), m)
}

// ---- Tests ----

// TestIssue_FederatedPath_RowAndResponseCarryNoKeyMaterial — федеративный ключ
// записывается видом FEDERATED с перечнем доверенных субъектов и без своего
// ключевого материала; ответ называет клиента идентификатором строки и
// ключевого материала не несёт.
func TestIssue_FederatedPath_RowAndResponseCarryNoKeyMaterial(t *testing.T) {
	repo := &stubSAClientRepo{}
	ops := &stubOpsRepo{}
	u := newOwnIssueUC(repo, ops)

	in := IssueInput{
		ServiceAccountID: "sva_test000000000000",
		CreatedByUserID:  "usr_admin00000000000",
		TrustedSubjects: []domain.TrustedSubject{
			{
				Issuer:         "https://token.actions.githubusercontent.com",
				SubjectPattern: "^repo:acme/infra:ref:refs/heads/main$",
				PublicKeyPEM:   testIssuerPublicKeyPEM,
				KeyAlgorithm:   "ES256",
			},
		},
	}

	op, err := u.Execute(context.Background(), in)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if op == nil {
		t.Fatal("nil op")
	}
	waitForOp(t, ops)

	if !repo.insertOK {
		t.Fatal("repo.Insert not called")
	}
	if repo.inserted.CredentialKind != domain.CredentialKindFederated {
		t.Errorf("row kind = %q, want FEDERATED", repo.inserted.CredentialKind)
	}
	if len(repo.inserted.TrustedSubjects) != 1 {
		t.Fatalf("TrustedSubjects len = %d, want 1", len(repo.inserted.TrustedSubjects))
	}
	if repo.inserted.PublicKeyPEM != "" || repo.inserted.KeyAlgorithm != "" {
		t.Errorf("federated row must not carry public_key_pem/key_algorithm, got %+v", repo.inserted)
	}

	if ops.lastResp == nil {
		t.Fatal("MarkDone response nil")
	}
	resp := &iamv1.IssueSAKeyResponse{}
	if err := anyUnmarshalTo(ops.lastResp, resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.PrivateKeyPem != "" || resp.PublicKeyPem != "" || resp.Algorithm != "" {
		t.Errorf("federated response must omit key material; got priv-len=%d pub-len=%d alg=%q",
			len(resp.PrivateKeyPem), len(resp.PublicKeyPem), resp.Algorithm)
	}
	if resp.ClientId == "" || resp.ClientId != string(repo.inserted.ID) || resp.KeyId != resp.ClientId {
		t.Errorf("ClientId = %q, KeyId = %q, row id = %q: клиент называется идентификатором строки",
			resp.ClientId, resp.KeyId, repo.inserted.ID)
	}
}

// TestIssue_FederatedPath_InvalidTrustedSubject_Rejected — bad regex must
// surface as InvalidArgument before any DB call.
func TestIssue_FederatedPath_InvalidTrustedSubject_Rejected(t *testing.T) {
	repo := &stubSAClientRepo{}
	ops := &stubOpsRepo{}
	u := newOwnIssueUC(repo, ops)

	_, err := u.Execute(context.Background(), IssueInput{
		ServiceAccountID: "sva_test000000000000",
		CreatedByUserID:  "usr_admin00000000000",
		TrustedSubjects: []domain.TrustedSubject{
			{Issuer: "https://x", SubjectPattern: "(["}, // invalid RE2
		},
	})
	if grpcstatus.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
	if repo.insertOK {
		t.Error("repo must not be called on validation failure")
	}
	if ops.created {
		t.Error("no operation is started on validation failure")
	}
}

// TestIssue_PrivateKeyJWT_Path_StillWorks — regression: empty
// TrustedSubjects keeps the private_key_jwt behaviour intact.
func TestIssue_PrivateKeyJWT_Path_StillWorks(t *testing.T) {
	repo := &stubSAClientRepo{}
	ops := &stubOpsRepo{}
	u := newOwnIssueUC(repo, ops)

	_, err := u.Execute(context.Background(), IssueInput{
		ServiceAccountID: "sva_test000000000000",
		CreatedByUserID:  "usr_admin00000000000",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	waitForOp(t, ops)

	if repo.inserted.CredentialKind != domain.CredentialKindKeypair {
		t.Errorf("row kind = %q, want KEYPAIR", repo.inserted.CredentialKind)
	}
	if repo.inserted.PublicKeyPEM == "" || repo.inserted.KeyAlgorithm != "ES256" {
		t.Errorf("row must carry public_key_pem + ES256; got pem-len=%d alg=%q",
			len(repo.inserted.PublicKeyPEM), repo.inserted.KeyAlgorithm)
	}
	resp := &iamv1.IssueSAKeyResponse{}
	if err := anyUnmarshalTo(ops.lastResp, resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.GetPrivateKeyPem() == "" {
		t.Error("the private half must be handed over exactly once")
	}
}
