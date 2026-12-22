// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	counts      map[string]int
	transitions map[accountSeedRoleTransition]int
	system      bool
	findings    []string
}

const (
	accountSeedBaseline = "0001_initial.sql"
	accountSeedRoleMove = "20261214090000_system_roles_carry_canonical_ids.sql"
)

type accountSeedRoleTransition struct {
	insertFile string
	seedRename
}

var accountSeedRoleTransitions = []accountSeedRoleTransition{
	{accountSeedBaseline, seedRename{file: accountSeedRoleMove, table: "kaname.roles", from: "rol000000000sysadmin", to: "rol58ksy03r9xd053my3"}},
	{accountSeedBaseline, seedRename{file: accountSeedRoleMove, table: "kaname.roles", from: "rol000000000sysviewer", to: "rol6ht762gm6sj2cdvan"}},
}

func inspectAccountSeedHistory(sources map[string]string) accountSeedHistory {
	result := accountSeedHistory{counts: map[string]int{}, transitions: map[accountSeedRoleTransition]int{}}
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
					result.transitions[accountSeedRoleTransition{path, move}]++
				}
				checkID(move.file, table, move.to)
				id = move.to
			}
		}
	}
	if len(result.counts) == 0 {
		result.findings = append(result.findings, "migration history contains no seeded IDs")
	}
	for _, transition := range accountSeedRoleTransitions {
		if n := result.transitions[transition]; n != 1 {
			result.findings = append(result.findings, fmt.Sprintf("%s: expected one system role transition %s (%s) -> %s, found %d",
				transition.file, transition.from, transition.insertFile, transition.to, n))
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
		name := filepath.Base(p)
		require.NotContains(t, sources, name, "duplicate migration filename %s", p)
		sources[name] = string(data)
	}
	history := inspectAccountSeedHistory(sources)
	t.Logf("migrations=%d id counts=%v", len(sources), history.counts)
	require.Empty(t, history.findings)
	require.NotEmpty(t, history.counts)
	require.True(t, history.system)
	for _, transition := range accountSeedRoleTransitions {
		require.Equal(t, domain.AccountIDReserved, domain.JudgeAccountID(transition.from))
		require.Equal(t, domain.AccountIDReserved, domain.JudgeAccountID(transition.to))
		t.Logf("role %s (%s) -> %s (%s)", transition.from, transition.insertFile, transition.to, transition.file)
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
	original := sources[accountSeedRoleMove]
	require.NotEmpty(t, original)
	for _, transition := range accountSeedRoleTransitions {
		t.Run("without "+transition.from, func(t *testing.T) {
			statement := fmt.Sprintf("UPDATE %s SET id = '%s' WHERE id = '%s';", transition.table, transition.to, transition.from)
			require.Equal(t, 1, strings.Count(original, statement))
			sources[transition.file] = strings.Replace(original, statement, "NULL;", 1)
			t.Cleanup(func() { sources[transition.file] = original })
			findings := inspectAccountSeedHistory(sources).findings
			require.Len(t, findings, 1)
			require.Contains(t, findings[0], transition.from)
			require.Contains(t, findings[0], transition.to)
			require.Contains(t, findings[0], transition.file)
		})
		require.Empty(t, inspectAccountSeedHistory(sources).findings)
	}
	delete(sources, accountSeedRoleMove)
	missing := inspectAccountSeedHistory(sources).findings
	require.Len(t, missing, len(accountSeedRoleTransitions))
	for i, transition := range accountSeedRoleTransitions {
		require.Contains(t, missing[i], transition.from)
		require.Contains(t, missing[i], transition.file)
	}
	require.Contains(t, inspectAccountSeedHistory(nil).findings, "migration history contains no seeded IDs")
}

// TestAccountIDRecognizerSource is the file predicate from AID-39.
func TestAccountIDRecognizerSource(t *testing.T) {
	const file = "account_id_form.go"
	path := platformtree.RequirePath(t, "services/iam/internal/domain/"+file)
	data, err := os.ReadFile(path) // #nosec G304 -- resolved repository source for AID-39
	require.NoError(t, err)
	require.NotEmpty(t, strings.TrimSpace(string(data)), "%s", path)
	catalogCalls := regexp.MustCompile(`KnownPrefixes\(|KnownHyphenPrefixes\(|HasKnownPrefix\(|corevalidate\.`)
	require.NotRegexp(t, catalogCalls, string(data), "%s calls a foundation catalog", path)
	t.Logf("%s: bytes=%d foundation catalog references=0", file, len(data))
}
