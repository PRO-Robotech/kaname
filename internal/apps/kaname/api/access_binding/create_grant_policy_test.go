// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/grant_delegation"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type createGrantCallback = func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error

type createGrantRunner struct {
	run func(context.Context, domain.Subject, domain.AccessBinding, bool, bool, createGrantCallback) error
}

func (r createGrantRunner) RunBindingAuthorizationDecision(ctx context.Context, actor domain.Subject, b domain.AccessBinding, create, delegated bool, _ func(domain.AccessBinding, domain.Role) []ab.RelationTuple, apply createGrantCallback) error {
	return r.run(ctx, actor, b, create, delegated, apply)
}

func (r createGrantRunner) RunBindingDecision(ctx context.Context, actor domain.Subject, b domain.AccessBinding, create bool, _ func(domain.AccessBinding, domain.Role) []ab.RelationTuple, apply createGrantCallback) error {
	return r.run(ctx, actor, b, create, false, apply)
}

func (r createGrantRunner) RunDelegatedBindingDecision(ctx context.Context, actor domain.Subject, b domain.AccessBinding, _ func(domain.AccessBinding, domain.Role) []ab.RelationTuple, apply createGrantCallback) error {
	return r.run(ctx, actor, b, true, true, apply)
}

type createGrantWriter struct {
	kaname.SemanticSourceReader
	directReads   int
	fenceReads    int
	admittedActor domain.Subject
	bindings      createGrantBindingReader
}

func (w *createGrantWriter) SemanticBundle() *granteffect.Bundle {
	w.directReads++
	return nil
}

type createGrantFence struct{ kaname.AuthorityFence }

func (createGrantFence) DecisionAt() time.Time { return time.Unix(2, 0) }

func (w *createGrantWriter) AuthorityFence() kaname.AuthorityFence {
	w.fenceReads++
	return createGrantFence{}
}

func (w *createGrantWriter) AdmitSourceActor(_ context.Context, actor domain.Subject) (kaname.SourceReadCost, error) {
	w.admittedActor = actor
	return kaname.SourceReadCost{}, nil
}

func (w *createGrantWriter) AccessBindings() ab.ReaderIface { return &w.bindings }

type createGrantBindingReader struct {
	ab.ReaderIface
	delegations createGrantDelegationReader
}

func (r *createGrantBindingReader) GrantDelegations() grant_delegation.ReaderIface {
	return &r.delegations
}

type createGrantDelegationReader struct {
	grant_delegation.ReaderIface
	readID domain.GrantDelegationID
}

func (r *createGrantDelegationReader) Get(_ context.Context, id domain.GrantDelegationID) (domain.GrantDelegation, error) {
	r.readID = id
	return domain.GrantDelegation{}, iamerr.ErrUnavailable
}

func TestBindingCreationGrantRefusalStopsFullCallbacks(t *testing.T) {
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva00000000000000001"}
	ctx := operations.WithPrincipal(context.Background(), operations.Principal{Type: string(actor.Type), ID: string(actor.ID)})
	delegation := domain.GrantDelegationID("gdl00000000000000001")
	for _, tc := range []struct {
		name          string
		worker        bool
		delegated     bool
		replaceHeldID bool
	}{
		{name: "direct admission"},
		{name: "direct worker", worker: true},
		{name: "delegated admission", delegated: true},
		{name: "delegated worker", worker: true, delegated: true},
		{name: "delegated worker refuses changed ID", worker: true, delegated: true, replaceHeldID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expired := time.Unix(1, 0)
			request := domain.AccessBinding{ID: "acb00000000000000001", RoleID: "rol00000000000000001", ExpiresAt: &expired,
				Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: "usr00000000000000001"}}}
			if tc.worker && tc.delegated {
				request.DelegationID = delegation
			}
			w := &createGrantWriter{}
			var decisions []bool
			u := (&CreateAccessBindingUseCase{delegated: &DelegatedGrantPath{}}).WithBindingDecisions(createGrantRunner{
				run: func(ctx context.Context, caller domain.Subject, b domain.AccessBinding, create, delegated bool, apply createGrantCallback) error {
					require.Equal(t, actor, caller)
					require.True(t, create)
					require.Equal(t, request.DelegationID, b.DelegationID)
					decisions = append(decisions, delegated)
					if !tc.worker && tc.delegated && !delegated {
						return iamerr.ErrPermissionDenied // Exercise the admission-only fallback.
					}
					held := b
					if delegated {
						held.DelegationID = delegation
					}
					if tc.replaceHeldID {
						held.DelegationID = "gdl00000000000000002"
					}
					return apply(ctx, w, held, domain.Role{ID: held.RoleID})
				},
			})
			var err error
			if tc.worker {
				result, workerErr := u.doCreate(ctx, request, "audit-actor")
				err = workerErr
				require.Nil(t, result)
			} else {
				var captured domain.GrantDelegationID
				captured, err = u.checkBindingDecision(ctx, request)
				require.Empty(t, captured)
			}
			wantDecisions := []bool{tc.delegated}
			if !tc.worker && tc.delegated {
				wantDecisions = []bool{false, true}
			}
			require.Equal(t, wantDecisions, decisions)
			require.Zero(t, w.fenceReads, "must refuse before checking expiration or writing")
			if tc.replaceHeldID {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.Zero(t, w.admittedActor)
				require.Empty(t, w.bindings.delegations.readID)
				return
			}
			require.Equal(t, codes.Unavailable, status.Code(err))
			if tc.delegated {
				require.Zero(t, w.directReads)
				require.Equal(t, actor, w.admittedActor)
				require.Equal(t, delegation, w.bindings.delegations.readID)
			} else {
				require.Equal(t, 1, w.directReads)
				require.Zero(t, w.admittedActor)
			}
		})
	}
}
