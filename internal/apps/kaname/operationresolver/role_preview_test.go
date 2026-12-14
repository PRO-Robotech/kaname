// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package operationresolver

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	reporole "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestRoleRecoveryReadsPreviewFromExistingReader(t *testing.T) {
	const id = "rol0000000000000targ"
	metadata, err := anypb.New(&iamv1.UpdateRoleMetadata{RoleId: id})
	require.NoError(t, err)
	readFailed := errors.New("role segment query failed")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "filters the withdrawn verb"},
		{name: "leaves recovery pending when the query fails", err: readFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd := &roleRecoveryReader{err: tc.err}
			repo := &roleRecoveryRepo{rd: rd}
			resolver := New(repo, catalogfixture.Source(), nil)
			result, err := resolver.Resolve(t.Context(), operations.Operation{Metadata: metadata})
			require.Equal(t, 1, repo.opens)
			require.Equal(t, []string{"get", "segments", "rollback"}, rd.calls)
			require.ElementsMatch(t, []domain.RoleSegment{
				{RoleID: id, ObjectType: "iam.project", Verb: "list"},
				{RoleID: id, ObjectType: "iam.project", Verb: "update"},
			}, rd.declared)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.Nil(t, result.Response)
				return
			}
			require.NoError(t, err)
			require.Equal(t, operations.OutcomeDone, result.Outcome)
			require.NotNil(t, result.Response)
			var role iamv1.Role
			require.NoError(t, result.Response.UnmarshalTo(&role))
			require.Len(t, role.GetRules(), 1)
			require.Equal(t, []string{"list", "update"}, role.GetRules()[0].GetVerbs())
			require.Equal(t, []string{"list"}, role.GetAuthoredVerbs())
			require.Equal(t, []string{"list"}, role.GetEffectiveVerbs())
			require.Empty(t, role.GetVerbNotes())
			require.Zero(t, role.GetDeclaredSegments())
		})
	}
}

type roleRecoveryRepo struct {
	kanamerepo.Repository
	rd    kanamerepo.Reader
	opens int
}

func (r *roleRecoveryRepo) Reader(context.Context) (kanamerepo.Reader, error) {
	r.opens++
	return r.rd, nil
}

type roleRecoveryReader struct {
	kanamerepo.Reader
	reporole.ReaderIface
	err      error
	calls    []string
	declared []domain.RoleSegment
}

func (r *roleRecoveryReader) Roles() reporole.ReaderIface { return r }

func (r *roleRecoveryReader) Get(_ context.Context, id domain.RoleID) (domain.Role, error) {
	r.calls = append(r.calls, "get")
	return domain.Role{
		ID: id, Name: "editor", AccountID: "acc0000000000000updt",
		Rules:     domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"list", "update"}}},
		Integrity: domain.HealthOf(2, 1),
	}, nil
}

func (r *roleRecoveryReader) UnresolvedSegments(_ context.Context, declared []domain.RoleSegment) (map[domain.RoleID][]domain.RoleSegment, error) {
	r.calls = append(r.calls, "segments")
	r.declared = declared
	out := make(map[domain.RoleID][]domain.RoleSegment)
	for _, segment := range declared {
		if segment.Verb == "update" {
			out[segment.RoleID] = append(out[segment.RoleID], segment)
		}
	}
	return out, r.err
}

func (r *roleRecoveryReader) Rollback(context.Context) error {
	r.calls = append(r.calls, "rollback")
	return nil
}
