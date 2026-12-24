// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

type bindingReadLoginRepo struct {
	*abFakeRepo
	scope                          domain.OperationScope
	sessionErr                     error
	bindingReads                   int
	subjectReads, materializations int
}

func (r *bindingReadLoginRepo) OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error) {
	return bindingReadLoginSnapshot{&abFakeReader{repo: r.abFakeRepo}, newABQueriesStub(), &denyingFGA{}, r}, nil
}

type bindingReadLoginSnapshot struct {
	*abFakeReader
	*abQueriesStub
	*denyingFGA
	source *bindingReadLoginRepo
}

func (s bindingReadLoginSnapshot) OperationSession(_ context.Context, user domain.UserID, session domain.HumanSessionID, issuance string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	if string(user) != string(multiSubjectBindingSubjects[1].ID) || session != "" || issuance != "binding-read-issuance" {
		return "", domain.OperationScope{}, false, nil
	}
	if s.source.sessionErr != nil {
		return "", domain.OperationScope{}, false, s.source.sessionErr
	}
	return "hss-0000000000000000a", s.source.scope, true, nil
}

func (s bindingReadLoginSnapshot) AccessBindings() repoab.ReaderIface {
	return bindingReadLoginRows{s.abFakeReader.AccessBindings(), s.source}
}

type bindingReadLoginRows struct {
	repoab.ReaderIface
	source *bindingReadLoginRepo
}

func (r bindingReadLoginRows) Get(ctx context.Context, binding domain.AccessBindingID) (domain.AccessBinding, error) {
	r.source.bindingReads++
	return r.ReaderIface.Get(ctx, binding)
}

func (r bindingReadLoginRows) ListSubjects(ctx context.Context, binding domain.AccessBindingID) ([]domain.Subject, error) {
	r.source.subjectReads++
	return r.ReaderIface.ListSubjects(ctx, binding)
}

func (r bindingReadLoginRows) ListMaterializedAtForBindings(ctx context.Context, bindings []domain.AccessBindingID) (map[domain.AccessBindingID]time.Time, error) {
	r.source.materializations++
	return r.ReaderIface.ListMaterializedAtForBindings(ctx, bindings)
}

func bindingReadLoginContext(ctx context.Context) context.Context {
	principal := operations.Principal{Type: "user", ID: string(multiSubjectBindingSubjects[1].ID)}
	ctx = operations.WithPrincipal(ctx, principal)
	ctx = grpcsrv.WithTrustedPrincipal(ctx, principal, true)
	return edgecredential.From(metadata.NewIncomingContext(ctx, metadata.Pairs(principalwire.MetaTokenJti, "binding-read-issuance")))
}

func TestGetAccessBindingChecksLoginBeforeProjecting(t *testing.T) {
	const (
		accountA = "acc00000000000000001"
		accountB = "acc00000000000000002"
		projectB = "prj00000000000000002"
	)
	fixture := newABFakeRepo("usr_owner-----------", accountB, projectB, "rol_v---------------", "kaname.view", nil)
	id := seedMultiSubjectBinding(fixture)
	fixture.ab.Scope = domain.ScopeProject
	fixture.ab.ResourceType = "project"
	fixture.ab.ResourceID = projectB
	fixture.ab.Status = domain.AccessBindingStatusRevoked
	repo := &bindingReadLoginRepo{abFakeRepo: fixture, scope: domain.OperationScope{AccountID: accountA}}
	ctx := bindingReadLoginContext(t.Context())
	get := NewGetAccessBindingUseCase(repo)

	_, denied := get.Execute(ctx, id)
	_, absent := get.Execute(ctx, hideExistenceAbsentID)
	require.Equal(t, codes.PermissionDenied, status.Code(denied))
	require.Equal(t, status.Convert(absent).Proto(), status.Convert(denied).Proto())
	require.Zero(t, repo.subjectReads)
	require.Zero(t, repo.materializations)

	repo.scope = domain.OperationScope{AccountID: accountB}
	out, err := get.Execute(ctx, id)
	require.NoError(t, err)
	require.Equal(t, id, out.ID)
	require.Equal(t, domain.AccessBindingStatusRevoked, out.Status)
	require.Equal(t, multiSubjectBindingSubjects, out.Subjects)
	require.Equal(t, 1, repo.subjectReads)
	require.Equal(t, 1, repo.materializations)
}

func TestGetAccessBindingSessionUnavailablePrecedesBindingLookup(t *testing.T) {
	fixture := newABFakeRepo("usr_owner-----------", "acc00000000000000002", "prj00000000000000002", "rol_v---------------", "kaname.view", nil)
	id := seedMultiSubjectBinding(fixture)
	repo := &bindingReadLoginRepo{abFakeRepo: fixture, sessionErr: errors.New("session lookup failed")}
	ctx := bindingReadLoginContext(t.Context())
	get := NewGetAccessBindingUseCase(repo)

	_, existing := get.Execute(ctx, id)
	_, missing := get.Execute(ctx, hideExistenceAbsentID)
	require.Equal(t, codes.Unavailable, status.Code(existing))
	require.Equal(t, status.Convert(existing).Proto(), status.Convert(missing).Proto())
	require.Zero(t, repo.bindingReads)
}
