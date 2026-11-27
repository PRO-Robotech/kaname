// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
	gstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

type refusingLabelAuthority struct {
	target domain.ServiceAccount
	mask   []string
	actor  domain.Subject
}

func (f *refusingLabelAuthority) ExecutePreparedWrite(ctx context.Context, open func(context.Context) (kaname.Writer, error), _ func(context.Context, kaname.Writer) error) error {
	_, err := open(ctx)
	return err
}

func (f *refusingLabelAuthority) ServiceAccountMetadataWriter(_ context.Context, target domain.ServiceAccount, mask []string, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	f.target, f.mask, f.actor = target, mask, actor
	return nil, iamerr.ErrPermissionDenied
}

type labelAuthorityOps struct {
	lcsOps
	done    bool
	failure *gstatus.Status
}

func (o *labelAuthorityOps) MarkDone(context.Context, string, *anypb.Any) error {
	o.done = true
	return nil
}

func (o *labelAuthorityOps) MarkError(_ context.Context, _ string, failure *gstatus.Status) error {
	o.failure = failure
	return nil
}

func TestUpdateServiceAccountLegacyLabelAuthorityUsesPersistenceMask(t *testing.T) {
	old := domain.Labels{"team": "old"}
	for _, tc := range []struct {
		name        string
		mask        []string
		body        domain.Labels
		wantsLabels bool
		wantLabels  domain.Labels
		wantRawMask []string
	}{
		{name: "explicit clear", mask: []string{"labels"}, wantsLabels: true, wantLabels: domain.Labels{}},
		{name: "implicit clear", body: domain.Labels{}, wantsLabels: true, wantLabels: domain.Labels{}},
		{name: "implicit update", body: domain.Labels{"team": "new"}, wantsLabels: true, wantLabels: domain.Labels{"team": "new"}},
		{name: "implicit repeat", body: old, wantsLabels: true, wantLabels: old},
		{name: "omit labels", wantRawMask: []string{"name", "description"}},
		{name: "ignore labels outside mask", mask: []string{"description"}, body: domain.Labels{"team": "ignored"}, wantRawMask: []string{"description"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newLcsRepo(old)
			ops := &labelAuthorityOps{}
			factory := &refusingLabelAuthority{}
			update := NewUpdateServiceAccountUseCase(repo, ops).WithServiceAccountLabelAuthorityWriter(factory)
			ctx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "user", ID: lcsOwnerID})
			desc := domain.Description("updated")
			op, err := update.Execute(ctx, UpdateServiceAccountInput{ID: lcsSaID, Description: &desc, Labels: tc.body, UpdateMask: tc.mask})
			require.NoError(t, err)
			require.NotNil(t, op)
			wait, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			require.NoError(t, operations.Wait(wait))
			require.Empty(t, repo.reconciled())
			require.Equal(t, old, repo.sa.Labels)
			if tc.wantsLabels {
				require.Equal(t, domain.ServiceAccountID(lcsSaID), factory.target.ID)
				require.Equal(t, tc.wantLabels, factory.target.Labels)
				require.ElementsMatch(t, tc.mask, factory.mask)
				require.Equal(t, domain.Subject{Type: domain.SubjectTypeUser, ID: lcsOwnerID}, factory.actor)
				require.False(t, ops.done)
				require.NotNil(t, ops.failure)
				require.Equal(t, int32(codes.PermissionDenied), ops.failure.Code)
				require.Empty(t, repo.writeMasks)
				return
			}
			require.Empty(t, factory.target.ID)
			require.True(t, ops.done)
			require.Nil(t, ops.failure)
			require.Equal(t, [][]string{tc.wantRawMask}, repo.writeMasks)
			require.Equal(t, desc, repo.sa.Description)
		})
	}
}
