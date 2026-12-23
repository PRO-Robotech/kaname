// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	moduleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/module"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogstate"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const currentIAMFile = "second/manifest.yaml"

func currentDeliveryPair(t *testing.T, s *bootRevisionStand) (config.ManifestsConfig, []byte, []byte) {
	t.Helper()
	iam := s.doc.i(1)
	without, err := publicreadfixture.WithoutRevision(iam)
	require.NoError(t, err)
	dir := writeDelivery(t, map[string]string{
		"first/manifest.yaml": string(s.doc.r(1, true)),
		currentIAMFile:        string(iam),
	})
	return config.ManifestsConfig{Dir: dir, Required: true, Contract: manifest.ContractCurrent}, iam, without
}

func Test865_21_CurrentBootRequiresEveryRevision(t *testing.T) {
	s := newBootRevisionStand(t)
	cfg, iam, without := currentDeliveryPair(t, s)
	before := catalogstate.Fingerprint(t, s.ctx, s.pool)
	path := filepath.Join(cfg.Dir, currentIAMFile)
	require.NoError(t, os.WriteFile(path, without, 0600))
	ms, docs, err := loadDeliveredManifests(s.log, cfg)
	require.ErrorContains(t, err, "manifest: revision is required")
	require.ErrorContains(t, err, currentIAMFile)
	require.Nil(t, ms)
	require.Nil(t, docs)
	require.Equal(t, before, catalogstate.Fingerprint(t, s.ctx, s.pool))

	legacy := cfg
	legacy.Contract = ""
	accepted, originals, err := loadDeliveredManifests(s.log, legacy)
	require.NoError(t, err)
	require.Len(t, accepted, 2)
	require.Equal(t, without, originals[1].Bytes)
	require.NoError(t, os.WriteFile(path, iam, 0600))
	ms, docs, err = loadDeliveredManifests(s.log, cfg)
	require.NoError(t, err)
	require.Len(t, docs, 2)
	require.Equal(t, iam, docs[1].Bytes)
	applier := modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(s.pool)).WithDeliveryContract(cfg.Contract)
	applied, _, err := applyDeliveredManifests(s.ctx, s.log, applier, ms)
	require.NoError(t, err)
	require.Len(t, applied, 2)
	require.Equal(t, i64(1), s.appliedRevision("iam"))
	require.Equal(t, i64(1), s.appliedRevision("probemod"))
}

type currentDeliveryAdmin struct{}

func (currentDeliveryAdmin) Check(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func Test865_22_CurrentCommandsRecheckDelivery(t *testing.T) {
	s := newBootRevisionStand(t)
	cfg, iam, without := currentDeliveryPair(t, s)
	ctx := operations.WithPrincipal(s.ctx, operations.Principal{Type: "user", ID: "usr0000000000000000m"})
	delivery := newManifestDeliverySource(cfg)
	plan := moduleapp.NewPlanUseCase(delivery, kanamepg.NewCatalogRepo(s.pool), kanamepg.NewCatalogPlanRepo(s.pool)).WithAdminChecker(currentDeliveryAdmin{})
	writer := modulecatalog.NewVerbApplier(kanamepg.NewCatalogWriteRepo(s.pool)).WithDeliveryContract(cfg.Contract)
	apply := moduleapp.NewApplyUseCase(delivery, writer, shared.NewTerminalRefusalRepo(operations.NewRepo(s.pool, "kaname")), s.log).WithAdminChecker(currentDeliveryAdmin{})
	good, err := plan.Execute(ctx, "iam")
	require.NoError(t, err)
	require.NotEmpty(t, good.GetExpectedState())
	before := catalogstate.Fingerprint(t, s.ctx, s.pool)
	path := filepath.Join(cfg.Dir, currentIAMFile)
	require.NoError(t, os.WriteFile(path, without, 0600))
	no, err := plan.Execute(ctx, "iam")
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	require.ErrorContains(t, err, "manifest: revision is required")
	require.Nil(t, no)
	zero := int32(0)
	op, err := apply.Execute(ctx, "iam", good.GetExpectedState(), &zero, &zero)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	require.ErrorContains(t, err, "manifest: revision is required")
	require.Nil(t, op)
	require.Equal(t, before, catalogstate.Fingerprint(t, s.ctx, s.pool))
	require.NoError(t, os.WriteFile(path, iam, 0600))
	again, err := plan.Execute(ctx, "iam")
	require.NoError(t, err)
	require.Equal(t, good.GetExpectedState(), again.GetExpectedState())
}
