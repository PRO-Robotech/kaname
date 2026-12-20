// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/treecorpus"
	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/domain"
	migrationsapp "github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

// AID-39 observes both ends of a rename. The live form gate deliberately
// resolves through the rename, which would lose the historical collision.
type accountSeedHistory struct {
	counts   map[string]int
	roles    map[string]string
	system   bool
	findings []string
}

func inspectAccountSeedHistory(sources map[string]string) accountSeedHistory {
	result := accountSeedHistory{counts: map[string]int{}, roles: map[string]string{}}
	var names []string
	for path := range sources {
		names = append(names, path)
	}
	slices.Sort(names)
	moves := seedRenames(names, sources)
	checkID := func(path, table, id string) {
		result.counts[table]++
		account := table == "kaname.accounts"
		if domain.IsAccountID(id) != account {
			result.findings = append(result.findings, fmt.Sprintf("%s %s %q", path, table, id))
		}
		if account && id == "acc1a18042d81fb438d6" {
			result.system = true
		}
	}
	for _, path := range names {
		body := migrationsapp.MigrationUpSection(sources[path])
		rows, err := check.SeedIDs(body)
		if err != nil {
			result.findings = append(result.findings, path+" "+err.Error())
			continue
		}
		for _, row := range rows {
			table, id := row.Table, row.ID
			checkID(path, table, id)
			for _, move := range moves {
				if move.file <= path || move.table != table || move.from != id {
					continue
				}
				if table == "kaname.roles" {
					result.roles[move.to] = id
				}
				checkID(move.file, table, move.to)
				id = move.to
			}
		}
	}
	for _, target := range []string{domain.SystemAdminRoleID, domain.SystemViewerRoleID} {
		if result.roles[target] == "" {
			result.findings = append(result.findings, "missing system role transition to "+target)
		}
	}
	return result
}

func TestAccountIDSeedHistory(t *testing.T) {
	paths, err := treecorpus.UnderWithSuffix(platformtree.RequirePath(t, iamMigrationsDir), ".sql")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	sources := map[string]string{}
	for _, p := range paths {
		data, err := os.ReadFile(p) // #nosec G304 -- indexed migrations in this repository
		require.NoError(t, err)
		sources[filepath.Base(p)] = string(data)
	}
	history := inspectAccountSeedHistory(sources)
	t.Logf("migrations=%d id counts=%v", len(sources), history.counts)
	require.Empty(t, history.findings)
	require.NotEmpty(t, history.counts)
	require.True(t, history.system)
	for _, target := range []string{domain.SystemAdminRoleID, domain.SystemViewerRoleID} {
		before := history.roles[target]
		require.Equal(t, domain.AccountIDReserved, domain.JudgeAccountID(before))
		require.Equal(t, domain.AccountIDReserved, domain.JudgeAccountID(target))
		t.Logf("role %s -> %s", before, target)
	}
	// Change just the ID of the added role. The production verdict does not
	// depend on which seed history was loaded.
	const injected = "20990101000000_fixture.sql"
	for _, id := range []string{"new-tenant", "rol12345678901234567"} {
		sources[injected] = "-- +goose Up\nINSERT INTO kaname.roles (id) VALUES ('" + id + "');\n"
		report := inspectAccountSeedHistory(sources)
		require.Equal(t, history.counts["kaname.roles"]+1, report.counts["kaname.roles"])
		require.True(t, domain.IsAccountID("new-tenant"))
		if id == "new-tenant" {
			require.Len(t, report.findings, 1)
			require.Contains(t, report.findings[0], injected)
			require.Contains(t, report.findings[0], id)
		} else {
			require.Empty(t, report.findings)
		}
	}
	sources[injected] = `-- +goose Up
    insert into "kaname"."roles"
        (description, id)
        values (concat('one', ',two'), 'rol12345678901234567'),
               ('two', 'new-tenant');`
	multi := inspectAccountSeedHistory(sources)
	require.Equal(t, history.counts["kaname.roles"]+2, multi.counts["kaname.roles"])
	require.Len(t, multi.findings, 1)
	require.Contains(t, multi.findings[0], "new-tenant")
	sources[injected] = `-- +goose Up
DO $seed$ BEGIN
  INSERT INTO kaname.audit_outbox (id) VALUES (gen_random_uuid());
  INSERT INTO kaname.roles (id) VALUES ('new-tenant');
END $seed$;`
	nested := inspectAccountSeedHistory(sources)
	require.Len(t, nested.findings, 1)
	require.Contains(t, nested.findings[0], "new-tenant")
	require.Equal(t, history.counts["kaname.roles"]+1, nested.counts["kaname.roles"])
	for _, tail := range []string{"VALUES (lower('NEW-TENANT'))", "SELECT 'new-tenant'", "VALUES ('new-tenant', 'extra')"} {
		sources[injected] = "-- +goose Up\nINSERT INTO kaname.roles (id) " + tail + ";\n"
		got := inspectAccountSeedHistory(sources)
		require.Len(t, got.findings, 1)
		require.Contains(t, got.findings[0], injected)
		require.Contains(t, got.findings[0], "kaname.roles")
	}
	delete(sources, injected)
	const change = "20261214090000_system_roles_carry_canonical_ids.sql"
	original := sources[change]
	require.NotEmpty(t, original)
	for target, prior := range history.roles {
		if target != domain.SystemAdminRoleID && target != domain.SystemViewerRoleID {
			continue
		}
		sources[change] = strings.Replace(original, "SET id = '"+target+"' WHERE id = '"+prior+"'", "SET id = id WHERE id = '"+prior+"'", 1)
		require.Equal(t, []string{"missing system role transition to " + target}, inspectAccountSeedHistory(sources).findings)
		sources[change] = original
	}
	require.Empty(t, inspectAccountSeedHistory(sources).findings)
}
