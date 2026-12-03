// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package migrationsteps builds a test-only migration filesystem for fixtures
// that need to stop at an original source boundary within Registry delivery.
package migrationsteps

import (
	"bytes"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const (
	MainTip     int64 = 20261121160000
	RegistryTip int64 = 20261130153500

	authoringCatalog = "20261124020000_access_label_authoring_catalog.sql"
	receiptIndex     = "20261126055000_producer_receipt_catalog_coordinate.sql"
	stockOwner       = "20261130150750_stock_system_account_owner_fact.sql"
	stockParent      = "20261130151500_stock_system_account_cluster_fact.sql"
)

// FS replaces the single embedded Registry delivery migration with its original
// source boundaries for fixtures. Bootstrap a fixture with this FS, or start it
// on a database whose migration version is at or before MainTip. An existing
// RegistryTip record from the shipped migrations represents the atomic delivery.
// The reconstructed history ends at RegistryTip. Later migrations depend on
// the schema produced by the shipped atomic delivery.
func FS(t testing.TB) fs.FS {
	t.Helper()
	delivery, err := goose.NumericComponent(migrations.RegistryDeliveryFile)
	require.NoError(t, err)
	require.Equal(t, RegistryTip, delivery, "embedded Registry delivery version")
	raw, err := migrations.FS.ReadFile(migrations.RegistryDeliveryFile)
	require.NoError(t, err)

	result := make(fstest.MapFS)
	entries, err := fs.Glob(migrations.FS, "*.sql")
	require.NoError(t, err)
	var before int64
	for _, name := range entries {
		if name == migrations.RegistryDeliveryFile {
			continue
		}
		version, err := goose.NumericComponent(name)
		require.NoError(t, err, "migration %s", name)
		require.NotEqual(t, RegistryTip, version, "duplicate Registry delivery version in %s", name)
		if version > RegistryTip {
			continue
		}
		before = max(before, version)
		body, err := migrations.FS.ReadFile(name)
		require.NoError(t, err)
		result[name] = &fstest.MapFile{Data: body}
	}
	require.Equal(t, MainTip, before, "predecessor of the embedded Registry delivery migration")

	down := make(map[string][]byte)
	next := RegistryTip + 1
	for _, section := range migrations.RegistryDeliverySections(raw, false) {
		if section.Name == "" {
			continue
		}
		version, err := goose.NumericComponent(section.Name)
		require.NoError(t, err)
		require.Less(t, version, next, "Down source %s", section.Name)
		down[section.Name] = originalBody(section)
		next = version
	}

	previous := MainTip
	var stockBodies map[string][]byte
	for _, section := range migrations.RegistryDeliverySections(raw, true) {
		if section.Name == "" {
			continue
		}
		name := section.Name
		version, err := goose.NumericComponent(name)
		require.NoError(t, err)
		require.Greater(t, version, previous, "Up source %s", name)
		require.NotContains(t, result, name, "shipped migration conflicts with a reconstructed source")
		if version == RegistryTip {
			// Module seed setup follows the last original Up in the atomic delivery.
			// Its teardown already precedes the first named Down section.
			var found bool
			section.Body, _, found = section.CutAtAnnotation(section.Body, "owner module seed approvals")
			require.True(t, found, "module seed setup boundary after Up source %s", name)
		}
		upBody := originalBody(section)
		downBody, ok := down[name]
		require.True(t, ok, "Down source %s", name)
		delete(down, name)

		var file bytes.Buffer
		switch name {
		case authoringCatalog:
			stockBodies = map[string][]byte{
				stockOwner:  relocatedStockBody(t, section, upBody, "stock owner body"),
				stockParent: relocatedStockBody(t, section, upBody, "stock parent body"),
			}
			upBody = originalCatalogBody(t, section, upBody)
			downBody = originalCatalogBody(t, section, downBody)
		case stockOwner, stockParent:
			before, after, found := section.CutAtAnnotation(upBody, "relocated stock body")
			require.True(t, found, "historical slot for %s", name)
			body := stockBodies[name]
			require.NotEmpty(t, body, "relocated source for %s", name)
			upBody = bytes.Join([][]byte{before, body, after}, []byte("\n"))
			delete(stockBodies, name)
		case receiptIndex:
			// This source used a concurrent index before the atomic delivery.
			file.WriteString(migrations.SectionMarkerStem + "NO TRANSACTION\n")
			upBody = bytes.Replace(upBody,
				[]byte("-- Индекс создаётся в общей транзакции. Предыдущий прерванный\n"),
				[]byte("-- Goose фиксирует версию только после последней инструкции. Прерванный\n"), 1)
			upBody = bytes.Replace(upBody, []byte("\nCREATE INDEX IF NOT EXISTS "), []byte("\nCREATE INDEX CONCURRENTLY IF NOT EXISTS "), 1)
			downBody = bytes.Replace(downBody, []byte("DROP INDEX IF EXISTS "), []byte("DROP INDEX CONCURRENTLY IF EXISTS "), 1)
		}
		file.WriteString(migrations.SectionUpMarker + "\n")
		file.Write(upBody)
		file.WriteString("\n" + migrations.SectionDownMarker + "\n")
		file.Write(downBody)
		file.WriteByte('\n')
		result[name] = &fstest.MapFile{Data: file.Bytes()}
		previous = version
	}
	require.Empty(t, down, "Down source sections without Up counterparts")
	require.Empty(t, stockBodies, "relocated stock bodies without historical source slots")
	require.Equal(t, RegistryTip, previous, "last Registry delivery source version")
	return result
}

func originalBody(section migrations.RegistryDeliverySection) []byte {
	body, _, _ := section.CutAtAnnotation(section.Body, "restore migration settings")
	return bytes.ReplaceAll(body,
		[]byte("pg_temp.kaname_registry_delivery_require_drain()"),
		[]byte("kaname.authority_protocol_drain()"))
}

func relocatedStockBody(t testing.TB, section migrations.RegistryDeliverySection, body []byte, label string) []byte {
	t.Helper()
	_, rest, found := section.CutAtAnnotation(body, label)
	require.True(t, found, "begin %s", label)
	relocated, _, found := section.CutAtAnnotation(rest, "end "+label)
	require.True(t, found, "end %s", label)
	return relocated
}

func originalCatalogBody(t testing.TB, section migrations.RegistryDeliverySection, body []byte) []byte {
	t.Helper()
	// The fixture runs this section in its own fresh transaction, so it
	// uses the regular catalog admission and deferred commit trigger.
	before, setup, ok := section.CutAtAnnotation(body, "catalog admission setup")
	require.True(t, ok, "catalog admission setup")
	_, rest, ok := section.CutAtAnnotation(setup, "end catalog admission setup")
	require.True(t, ok, "end of catalog admission setup")
	original, _, ok := section.CutAtAnnotation(rest, "catalog admission cleanup")
	require.True(t, ok, "catalog admission cleanup")
	for _, call := range [][2]string{
		{"pg_temp._kaname_1043_catalog_installation_enter('catalog')", "kaname.authority_installation_enter_v2('catalog')"},
		{"pg_temp._kaname_1043_catalog_consumer_enter('global',ARRAY[]::text[],'[]'::jsonb,'catalog',active.model_id,active.catalog_id,active.projector_version,'participant','typed',NULL,2)", "kaname.authority_installation_enter_v3('catalog',active.model_id,active.catalog_id,active.projector_version)"},
	} {
		require.Equal(t, 1, bytes.Count(original, []byte(call[0])), "catalog admission call %s", call[0])
		original = bytes.Replace(original, []byte(call[0]), []byte(call[1]), 1)
	}
	return bytes.Join([][]byte{before, bytes.TrimPrefix(original, []byte("\n"))}, nil)
}
