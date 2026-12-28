// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	moduleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/module"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type catalogPublicationLostCommitReply struct {
	modulecatalog.CatalogPublicationTxRunner
	loseNext bool
}

func (r *catalogPublicationLostCommitReply) RunInCatalogPublicationTx(ctx context.Context, work func(context.Context, modulecatalog.CatalogPublicationWriter) error) error {
	err := r.CatalogPublicationTxRunner.RunInCatalogPublicationTx(ctx, work)
	if err == nil && r.loseNext {
		r.loseNext = false
		return errors.New("synthetic loss of publication COMMIT reply")
	}
	return err
}

func TestCatalogPublicationOperationReceiptSurvivesCommitReplyLoss(t *testing.T) {
	fixture := newInstallationBootstrapWorld(t)
	ctx, cancel := context.WithTimeout(fixture.principal, 90*time.Second)
	defer cancel()
	ownerPool := fixture.world.pool
	owner := kanamepg.New(ownerPool, nil)
	_, bundle := fullStartupTestBundle(t, ctx, ownerPool)
	baseline, err := owner.BootstrapCatalogPublication(ctx, bundle, nil)
	require.NoError(t, err)

	logger := quietLogger()
	runtime := fullStartupRuntimePool(t, ctx, ownerPool)
	cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}}
	_, startup, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	profile := startup.publication
	require.NotNil(t, profile)
	ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	checker := authzcascade.WrapAdmitted(relverdict.NewAsker(runtime), personmarks.New(runtime))
	runner := &catalogPublicationLostCommitReply{CatalogPublicationTxRunner: profile.writers}
	uc, err := moduleapp.NewPublicationUseCase(profile.store, runner, checker, ops, 2*1024*1024, logger)
	require.NoError(t, err)
	h := moduleapp.NewPublicationHandler(uc)

	prepare := func(document string) *iamv1.ApplyCatalogPublicationRequest {
		t.Helper()
		plan, err := h.PlanPublication(ctx, &iamv1.PlanCatalogPublicationRequest{Module: "erp", Document: []byte(document)})
		require.NoError(t, err)
		return &iamv1.ApplyCatalogPublicationRequest{
			Module: "erp", Document: []byte(document), StateToken: plan.GetStateToken(),
		}
	}
	apply := func(request *iamv1.ApplyCatalogPublicationRequest, loseReply bool) *operationpb.Operation {
		t.Helper()
		runner.loseNext = loseReply
		op, err := h.ApplyPublication(ctx, request)
		require.NoError(t, err)
		require.False(t, runner.loseNext, "the fault must occur after the wrapped transaction returns from COMMIT")
		require.True(t, op.GetDone())
		require.Nil(t, op.GetError())
		return op
	}
	assertReceipt := func(op *operationpb.Operation, revision int64, sameTx bool) {
		t.Helper()
		var response iamv1.ApplyCatalogPublicationResponse
		require.NoError(t, op.GetResponse().UnmarshalTo(&response))
		require.Equal(t, revision, response.GetModelRevision())
		got, err := ops.Get(ctx, op.GetId())
		require.NoError(t, err)
		require.True(t, got.Done)
		require.Nil(t, got.Error)
		require.True(t, proto.Equal(op.GetMetadata(), got.Metadata))
		require.True(t, proto.Equal(op.GetResponse(), got.Response))
		var applied, sameWrite, grantAdmission bool
		var digest string
		require.NoError(t, ownerPool.QueryRow(ctx, `SELECT coalesce(o.execution_effect='applied',false) AND o.execution_token IS NOT NULL,
			o.xmin=m.xmin, a.principal_id=o.principal_id AND a.principal_id=$3 AND a.target_type='iam.cluster', m.digest
			FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
			JOIN ONLY kaname.publication_model_revision m ON m.revision=$2 WHERE o.id=$1`, op.GetId(), revision, string(fixture.world.user)).
			Scan(&applied, &sameWrite, &grantAdmission, &digest))
		require.True(t, applied)
		require.True(t, grantAdmission)
		require.Equal(t, sameTx, sameWrite)
		require.Equal(t, digest, response.GetModelDigest())
	}
	request := prepare(replicaPublicationDocument)
	const switchAdmission = `UPDATE ONLY kaname.delivery_protocol SET response_review_pending=$1,
		operation_approved_epoch=CASE WHEN NOT $1 THEN operation_epoch END WHERE singleton`
	_, err = ownerPool.Exec(ctx, switchAdmission, true)
	require.NoError(t, err)
	refused, err := h.ApplyPublication(ctx, request)
	require.Nil(t, refused)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
	var noWrites bool
	require.NoError(t, ownerPool.QueryRow(ctx, `SELECT
		NOT EXISTS (SELECT FROM ONLY kaname.operations WHERE metadata_type=$1)
		AND NOT EXISTS (SELECT FROM ONLY kaname.operation_admissions WHERE metadata_type=$1)
		AND NOT EXISTS (SELECT FROM ONLY kaname.publication_model_revision WHERE revision>$2)`,
		"type.googleapis.com/kaname.cloud.iam.v1.ApplyCatalogPublicationMetadata", baseline.Revision).Scan(&noWrites))
	require.True(t, noWrites)
	_, err = ownerPool.Exec(ctx, switchAdmission, false)
	require.NoError(t, err)
	first := apply(request, true)
	assertReceipt(first, baseline.Revision+1, true)
	activateReplicaPublication(t, ctx, owner, baseline.Revision+1)
	require.NoError(t, profile.store.Refresh(ctx))

	repeat := apply(prepare(replicaPublicationDocument), false)
	require.NotEqual(t, first.Id, repeat.Id)
	assertReceipt(repeat, baseline.Revision+1, false)
	secondDoc := strings.Replace(replicaPublicationDocument, "revision: 1", "revision: 2", 1) + "      - {name: approve, class: update}\n"
	second := apply(prepare(secondDoc), false)
	assertReceipt(second, baseline.Revision+2, true)
	assertReceipt(first, baseline.Revision+1, true)
}
