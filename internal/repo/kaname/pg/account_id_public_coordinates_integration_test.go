// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"io"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	childapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/child_registration"
	internalapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	metadataapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/resource_metadata"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// These public RPCs expose a resource_id but do not address native accounts.
// Exercise the handlers at their authenticated boundary against the installed
// catalog. The caller has a real grant on a supported child resource.
func TestAccountID36_PublicMethodsOutsideAccountScope(t *testing.T) {
	r, runner, _, _, principal := childRuntimeModuleFixture(t)
	ctx := callerorigin.WithAssurance(callerorigin.With(operations.WithPrincipal(r.ctx, principal), callerorigin.PresentedCredential), "2")
	child := childapp.NewHandler(internalapp.NewUserChildRegistration(runner))
	full, _ := fullContractRepository(t, r)
	writers, err := kanamepg.NewMetadataMutationWriters(ctx, full, r.bundle)
	require.NoError(t, err)
	writer, err := writers.InstalledResourceMetadataUpdate(ctx)
	require.NoError(t, err)
	update, err := metadataapp.NewUpdateUseCase(writer, operations.NewRepo(r.runtime, "kaname"))
	require.NoError(t, err)
	cat, err := seed.LoadPermissionRegistry(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	metadata, err := metadataapp.NewHandler(kanamepg.NewResourceMetadataRepo(r.runtime, plans)).WithUpdate(update, cat)
	require.NoError(t, err)
	count := func() int {
		var n int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.operations`).Scan(&n))
		return n
	}
	before := count()
	for _, pair := range [][2]string{{r.b, "aid36-absent"}, {"acc1a18042d81fb438d6", ids.NewID(domain.PrefixAccount)}} {
		var first [3]string
		for idx, id := range pair {
			require.True(t, domain.IsAccountID(id))
			var live bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM kaname.accounts WHERE id=$1)`, id).Scan(&live))
			require.Equal(t, idx == 0, live, id)
			reg, regErr := child.Register(ctx, &iamv1.RegisterChildRequest{ResourceType: "iam.account", ResourceId: id})
			require.Nil(t, reg)
			require.Equal(t, codes.PermissionDenied, status.Code(regErr), "%v", regErr)
			got, readErr := metadata.Get(ctx, &iamv1.GetResourceMetadataRequest{ResourceType: "iam.account", ResourceId: id})
			require.Nil(t, got)
			require.Equal(t, codes.PermissionDenied, status.Code(readErr), "%v", readErr)
			op, writeErr := metadata.Update(ctx, &iamv1.UpdateResourceMetadataRequest{ResourceType: "iam.account", ResourceId: id, Patch: &iamv1.ResourceMetadataPatch{
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}, Labels: map[string]string{"team": "blue"},
			}})
			require.Nil(t, op)
			require.Equal(t, codes.InvalidArgument, status.Code(writeErr), "%v", writeErr)
			require.Equal(t, "invalid resource coordinate", status.Convert(writeErr).Message())
			answers := [3]string{regErr.Error(), readErr.Error(), writeErr.Error()}
			if idx == 0 {
				first = answers
			} else {
				require.Equal(t, first, answers)
			}
		}
	}
	require.Equal(t, before, count())
	registered, err := child.Register(ctx, &iamv1.RegisterChildRequest{ResourceType: "childstage.child", ResourceId: "container-one/aid36"})
	require.NoError(t, err)
	require.NotNil(t, registered.GetVersion())
}
