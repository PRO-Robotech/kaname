// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

type rid11StartupHandoffEvent struct {
	Message         string `json:"msg"`
	Phase           string `json:"phase"`
	StockModel      string `json:"stock_model_id"`
	StockCatalog    string `json:"stock_catalog_id"`
	StockProjector  string `json:"stock_projector_version"`
	TargetModel     string `json:"target_model_id"`
	TargetCatalog   string `json:"target_catalog_id"`
	TargetProjector string `json:"target_projector_version"`
}

func rid11ReadStartupHandoffEvent(path string) (rid11StartupHandoffEvent, bool, error) {
	stream, err := os.Open(path)
	if err != nil {
		return rid11StartupHandoffEvent{}, false, err
	}
	defer stream.Close()
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 4096), 1024*1024)
	for lines.Scan() {
		var event rid11StartupHandoffEvent
		if json.Unmarshal(lines.Bytes(), &event) == nil && event.Message == "full installation catalog waiting for owner handoff" {
			return event, true, nil
		}
	}
	return rid11StartupHandoffEvent{}, false, lines.Err()
}

// The parent only observes the child and the committed catalog. The child
// performs authentication and all catalog writes through the production root.
func rid11CompleteStockHandoff(t *testing.T, w *ridLifecycleWorld, child *rid02OwnedChild, mount string, ownerBefore int) {
	t.Helper()
	f := w.f
	a := f.protectedAuthority
	require.NotNil(t, a)
	stock := a.moduleSeedExecutor.Identity
	require.Equal(t, 2, a.moduleSeedExecutor.WriterContract)
	delivery := ridReadProtectedDelivery(t, mount)
	require.Len(t, delivery.documents, 1)
	require.True(t, bytes.Equal(w.delivery.Manifests.First, delivery.documents[0].Bytes), "F6 must use the original mounted bytes")

	ctx, cancel := context.WithTimeout(f.given.ctx, 45*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var event rid11StartupHandoffEvent
	for {
		select {
		case <-child.exited:
			t.Fatal("lawful RID11 exited before the production owner handoff")
		case <-ctx.Done():
			t.Fatal("lawful RID11 production owner handoff was not observed")
		case <-ticker.C:
		}
		observed, found, err := rid11ReadStartupHandoffEvent(filepath.Join(child.dir, "stdout"))
		require.NoError(t, err)
		if found {
			event = observed
			break
		}
	}

	require.Equal(t, "transition", event.Phase)
	require.Equal(t, stock, grantcoverage.Identity{ModelID: event.StockModel, CatalogID: event.StockCatalog, ProjectorVersion: event.StockProjector})
	expectedTransition := ridDeliveryHandoff{phase: "transition", identity: stock, contract: 2}
	require.Equal(t, expectedTransition, ridReadDeliveryHandoff(t, ctx, f), "the stock FULL identity must already be closed by the catalog commit")
	rows, err := kanamepg.NewCatalogRepo(f.given.pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	declared, err := modulecatalog.RowsOf(delivery.documents[0].Manifest)
	require.NoError(t, err)
	require.True(t, slices.Contains(rows.Live.Modules, declared.Module))
	observed := catalog.Rows{Modules: []string{declared.Module}}
	for _, resource := range rows.Live.Resources {
		if resource.Module == declared.Module {
			observed.Resources = append(observed.Resources, resource)
		}
	}
	for _, verb := range rows.Live.Verbs {
		if verb.Module == declared.Module {
			observed.Verbs = append(observed.Verbs, verb)
		}
	}
	declaredRows := catalog.Rows{Modules: []string{declared.Module}, Resources: declared.Resources, Verbs: declared.Verbs}
	want, err := catalog.CanonicalJSON(catalog.Halves{Live: declaredRows})
	require.NoError(t, err)
	got, err := catalog.CanonicalJSON(catalog.Halves{Live: observed})
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got), "the committed catalog must match the mounted F6 rows including their write descriptors")
	bundle, err := granteffect.NewBundle(ctx, delivery.model.text, rows, granteffect.ProjectorVersion, delivery.model.report.KeyTerms...)
	require.NoError(t, err)
	target := bundle.Identity()
	require.NotEqual(t, stock, target)
	require.Equal(t, target, grantcoverage.Identity{ModelID: event.TargetModel, CatalogID: event.TargetCatalog, ProjectorVersion: event.TargetProjector})
	require.Equal(t, expectedTransition, ridReadDeliveryHandoff(t, ctx, f))
	requireRIDNoDeliveredIdentities(t, readRIDStockPremise(t, f.given), 1)
	require.Equal(t, ownerBefore, a.ownerCommandSequence, "no owner command may prepare the F6 delivery before the transition")
	start, err := rid02ProcessStart(child.cmd.Process.Pid)
	require.NoError(t, err)
	require.Equal(t, child.start, start)

	a.finishDeliveryHandoff(t, f, mount, delivery, target, expectedTransition)
	require.Equal(t, ownerBefore+5, a.ownerCommandSequence, "owner stages, activates, verifies, enrolls and approves this mount")
	start, err = rid02ProcessStart(child.cmd.Process.Pid)
	require.NoError(t, err)
	require.Equal(t, child.start, start, "original serve continues after owner confirmation")
	rid11RequireInstalledHandoff(t, f, true)
	rid08Write(t, child.dir, "stock-full-owner-handoff", map[string]any{
		"stock": stock, "target": target, "stockPreflightTransition": true, "sameChildContinued": true,
	})
}
