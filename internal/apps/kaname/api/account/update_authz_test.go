// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

// update_authz_test.go — verifies UpdateAccountUseCase no longer double-gates
// by owner-equality: an account-editor (FGA `editor` relation, not the
// Account owner) is allowed; a non-member is still denied.

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	"github.com/PRO-Robotech/kaname/internal/service"
)

const (
	authzAcctID   = "acc0000000000000abcd"
	authzOwnerID  = "usr0000000000000ownr"
	authzEditorID = "usr0000000000000edit"
	authzOtherID  = "usr0000000000000othr"
)

// stubFGA — minimal in-memory clients.RelationStore for authz tests.
type stubFGA struct {
	mu    sync.Mutex
	store map[string]struct{}
}

func newStubFGA() *stubFGA { return &stubFGA{store: map[string]struct{}{}} }

func (s *stubFGA) allow(subject, relation, object string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store[subject+"|"+relation+"|"+object] = struct{}{}
}

func (s *stubFGA) Check(_ context.Context, subject, relation, object string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.store[subject+"|"+relation+"|"+object]
	return ok, nil
}

func (s *stubFGA) CheckWithContext(ctx context.Context, subject, relation, object string, _ map[string]any) (bool, error) {
	return s.Check(ctx, subject, relation, object)
}

func (s *stubFGA) BatchCheckWithContext(_ context.Context, subject, relation string, objects []string, _ map[string]any) ([]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]bool, len(objects))
	for i, obj := range objects {
		_, out[i] = s.store[subject+"|"+relation+"|"+obj]
	}
	return out, nil
}

func (s *stubFGA) ListSubjects(context.Context, string, string, string, int, string) ([]string, string, error) {
	return nil, "", nil
}

var _ clients.RelationStore = (*stubFGA)(nil)

// authzAcctRepo — fake Repo that stubs Accounts().Get with a fixed owner.
type authzAcctRepo struct{ ownerUserID domain.UserID }

func (f *authzAcctRepo) Reader(context.Context) (kanamerepo.Reader, error) {
	return &authzAcctReader{parent: f}, nil
}
func (f *authzAcctRepo) Writer(context.Context) (kanamerepo.Writer, error) {
	return &authzAcctWriter{authzAcctReader: authzAcctReader{parent: f}}, nil
}
func (f *authzAcctRepo) Close() {}

type authzAcctReader struct{ parent *authzAcctRepo }

func (r *authzAcctReader) Accounts() account.ReaderIface {
	return &authzAcctRdr{ownerUserID: r.parent.ownerUserID}
}
func (r *authzAcctReader) Projects() project.ReaderIface { return nil }
func (r *authzAcctReader) Users() user.ReaderIface       { return nil }
func (r *authzAcctReader) ServiceAccounts() service_account.ReaderIface {
	return nil
}
func (r *authzAcctReader) Groups() group.ReaderIface                  { return nil }
func (r *authzAcctReader) Roles() role.ReaderIface                    { return nil }
func (r *authzAcctReader) AccessBindings() access_binding.ReaderIface { return nil }
func (r *authzAcctReader) Commit(context.Context) error               { return nil }
func (r *authzAcctReader) Rollback(context.Context) error             { return nil }

type authzAcctWriter struct{ authzAcctReader }

func (w *authzAcctWriter) AccountsW() account.WriterIface { return &authzAcctWtr{} }
func (w *authzAcctWriter) ProjectsW() project.WriterIface { return nil }
func (w *authzAcctWriter) UsersW() user.WriterIface       { return nil }
func (w *authzAcctWriter) ServiceAccountsW() service_account.WriterIface {
	return nil
}
func (w *authzAcctWriter) GroupsW() group.WriterIface                               { return nil }
func (w *authzAcctWriter) RolesW() role.WriterIface                                 { return nil }
func (w *authzAcctWriter) AccessBindingsW() access_binding.WriterIface              { return nil }
func (w *authzAcctWriter) EmitAuditEvent(context.Context, service.AuditEvent) error { return nil }
func (w *authzAcctWriter) EmitFGARelationWrite(context.Context, []service.RelationTuple) error {
	return nil
}
func (w *authzAcctWriter) EmitFGARelationDelete(context.Context, []service.RelationTuple) error {
	return nil
}
func (w *authzAcctWriter) AdvisoryXactLock(context.Context, string) error { return nil }

type authzAcctRdr struct{ ownerUserID domain.UserID }

func (r *authzAcctRdr) Get(_ context.Context, id domain.AccountID) (domain.Account, error) {
	return domain.Account{
		ID:          id,
		Name:        "fake-acct",
		OwnerUserID: r.ownerUserID,
		CreatedAt:   time.Now().UTC(),
	}, nil
}
func (r *authzAcctRdr) List(context.Context, account.ListFilter) ([]domain.Account, string, error) {
	return nil, "", nil
}
func (r *authzAcctRdr) ExistsByName(context.Context, domain.AccountName) (bool, error) {
	return false, nil
}
func (r *authzAcctRdr) CountAccountsByOwner(context.Context, domain.UserID) (int, error) {
	return 0, nil
}

type authzAcctWtr struct{ authzAcctRdr }

func (w *authzAcctWtr) Insert(_ context.Context, a domain.Account) (domain.Account, error) {
	return a, nil
}
func (w *authzAcctWtr) Update(_ context.Context, a domain.Account, _ []string) (domain.Account, error) {
	return a, nil
}
func (w *authzAcctWtr) Delete(context.Context, domain.AccountID) error { return nil }
func (*authzAcctWtr) LockForRemoval(context.Context, domain.AccountID) ([]domain.UserID, error) {
	return nil, nil
}
func (*authzAcctWtr) LockOwner(context.Context, domain.UserID) error { return nil }

// ── tests ──────────────────────────────────────────────────────────────────

// account-editor (FGA editor relation, NOT the Account owner) is allowed —
// the legacy owner-equality guard would have wrongly denied this.
func TestUpdateAccount_Authz_EditorAllowed(t *testing.T) {
	repo := &authzAcctRepo{ownerUserID: authzOwnerID}
	fga := newStubFGA()
	fga.allow("user:"+authzEditorID, "editor", "account:"+authzAcctID)

	uc := NewUpdateAccountUseCase(repo, newFakeOpsRepo()).WithRelationStore(fga, nil)
	ctx := operations.WithPrincipal(context.Background(),
		operations.Principal{Type: "user", ID: authzEditorID})
	newName := domain.AccountName("renamed-acct")
	op, err := uc.Execute(ctx, UpdateAccountInput{
		ID:         authzAcctID,
		Name:       &newName,
		UpdateMask: []string{"name"},
	})
	require.NoError(t, err)
	require.NotNil(t, op)
}

// Account owner (no FGA relation needed) is still allowed — bootstrap path.
func TestUpdateAccount_Authz_OwnerAllowed(t *testing.T) {
	repo := &authzAcctRepo{ownerUserID: authzOwnerID}
	uc := NewUpdateAccountUseCase(repo, newFakeOpsRepo()).WithRelationStore(newStubFGA(), nil)
	ctx := operations.WithPrincipal(context.Background(),
		operations.Principal{Type: "user", ID: authzOwnerID})
	newName := domain.AccountName("renamed-acct")
	op, err := uc.Execute(ctx, UpdateAccountInput{
		ID:         authzAcctID,
		Name:       &newName,
		UpdateMask: []string{"name"},
	})
	require.NoError(t, err)
	require.NotNil(t, op)
}

// non-member (not owner, no FGA relation) is denied — no security regression.
func TestUpdateAccount_Authz_NonMemberDenied(t *testing.T) {
	repo := &authzAcctRepo{ownerUserID: authzOwnerID}
	uc := NewUpdateAccountUseCase(repo, newFakeOpsRepo()).WithRelationStore(newStubFGA(), nil)
	ctx := operations.WithPrincipal(context.Background(),
		operations.Principal{Type: "user", ID: authzOtherID})
	newName := domain.AccountName("renamed-acct")
	op, err := uc.Execute(ctx, UpdateAccountInput{
		ID:         authzAcctID,
		Name:       &newName,
		UpdateMask: []string{"name"},
	})
	require.Error(t, err)
	assert.Nil(t, op)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.PermissionDenied, st.Code())
}

// EmitReconcileEvent — T3/Q2 no-op stub (fake does not exercise the iam-direct reconcile trigger).
func (w *authzAcctWriter) EmitReconcileEvent(context.Context, string, string, string) error {
	return nil
}

// Visibility — дублёр структурных фактов о вызывающем не несёт: они читаются
// живой БД, и пробы, которые их проверяют, гоняют настоящий Postgres
// (services/iam/internal/apps/kaname/api/listvisibility). nil здесь означает
// «сузить нечем», и списочный use-case обязан на нём ОТКАЗАТЬ, а не листать
// ненаречённое.
func (r *authzAcctReader) Visibility() visibility.ReaderIface { return nil }

// Visibility — дублёр структурных фактов о вызывающем не несёт: они читаются
// живой БД, и пробы, которые их проверяют, гоняют настоящий Postgres
// (services/iam/internal/apps/kaname/api/listvisibility). nil здесь означает
// «сузить нечем», и списочный use-case обязан на нём ОТКАЗАТЬ, а не листать
// ненаречённое.
func (r *authzAcctWriter) Visibility() visibility.ReaderIface { return nil }

// EmitInviteMail — порт со-коммита намерения отправить письмо приглашения.
// Дублёр не глотает того, что настоящий отвергает: пустой адресат и пустой ключ
// партиции отвергаются здесь так же, как ограничением миграции, — иначе фикстура
// была бы снисходительнее продукта и скрыла бы ровно тот дефект, ради которого её
// подставляют.
func (w *authzAcctWriter) EmitInviteMail(_ context.Context, intent outboxtypes.InviteMailIntent) (bool, error) {
	if intent.To == "" {
		return false, fmt.Errorf("invite mail: recipient required")
	}
	if intent.UserID == "" {
		return false, fmt.Errorf("invite mail: user id required")
	}
	if intent.Limit.MaxPerWindow <= 0 || intent.Limit.Window <= 0 {
		return false, fmt.Errorf("invite mail: rate limit must be positive — there is no «unlimited»")
	}
	return true, nil
}

// Проверки доверенностей в этом дублёре не поддерживаются: отказ вместо фиктивного допуска.
func (w *authzAcctWriter) TransactionRelationChecker(*authzmodel.Plans) (kanamerepo.RelationChecker, error) {
	return nil, iamerr.ErrUnavailable
}
