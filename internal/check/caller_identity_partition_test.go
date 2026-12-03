// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/gitenv"
	"github.com/PRO-Robotech/kaname/internal/check"
)

const callerPartitionSchema = 1

type callerPartitionManifest struct {
	Schema         int      `json:"schema"`
	SourceRevision string   `json:"source_revision"`
	SourceTree     string   `json:"source_tree"`
	Registry       []string `json:"registry"`
	Selected       []string `json:"selected"`
}

type callerPartitionSemantic struct {
	ResolveCuts           uint64 `json:"resolve_cuts"`
	InitialSkips          uint64 `json:"initial_skips"`
	ObjectCuts            uint64 `json:"object_cuts"`
	CompletedInitialSkips uint64 `json:"completed_initial_skips"`
}

type callerPartitionReceipt struct {
	Schema         int                     `json:"schema"`
	SourceRevision string                  `json:"source_revision"`
	SourceTree     string                  `json:"source_tree"`
	RegistryCount  int                     `json:"registry_count"`
	RegistrySHA256 string                  `json:"registry_sha256"`
	Selected       []string                `json:"selected"`
	Reads          int                     `json:"reads"`
	ReadCounts     map[string]int          `json:"read_counts"`
	Semantic       callerPartitionSemantic `json:"semantic"`
}

func TestCallerIdentityRegisteredInventory(t *testing.T) {
	callerRequireExactPartitionRun(t)
	ctx, cancel := callerFullTreeTestContext(t)
	defer cancel()
	registry, err := check.CallerIdentityRegisteredInventoryForTest(ctx, moduleRoot(t), liveCallerDeclarations())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(registry, callerRoleUpdateRPC) {
		t.Fatalf("пропал зарегистрированный %s для контрольного чтения", callerRoleUpdateRPC)
	}
	callerPartitionOutput(t, "CALLER_IDENTITY_INVENTORY", struct {
		Schema         int      `json:"schema"`
		Registry       []string `json:"registry"`
		RegistrySHA256 string   `json:"registry_sha256"`
		AliasCases     []string `json:"alias_cases"`
	}{callerPartitionSchema, registry, callerRegistryDigest(registry), callerIdentityAliasForms})
}

func TestCallerIdentityRegisteredPartition(t *testing.T) {
	callerRequireExactPartitionRun(t)
	manifest := callerPartitionManifestFromEnv(t)
	root := moduleRoot(t)
	ctx, cancel := callerFullTreeTestContext(t)
	defer cancel()
	if err := callerCheckPartitionSource(ctx, root, manifest); err != nil {
		t.Fatal(err)
	}
	facts, err := check.CallerIdentityPartitionForTest(ctx, root, manifest.Registry, manifest.Selected, liveCallerDeclarations())
	if err != nil {
		t.Fatal(err)
	}
	if err := callerCheckPartitionSource(ctx, root, manifest); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(manifest.Selected, callerRoleUpdateRPC) {
		callerCheckRoleUpdateRead(t, facts.Reads)
	}
	var reads int
	for _, count := range facts.ReadCounts {
		reads += count
	}
	callerPartitionOutput(t, "CALLER_IDENTITY_PARTITION", callerPartitionReceipt{
		Schema:         callerPartitionSchema,
		SourceRevision: manifest.SourceRevision,
		SourceTree:     manifest.SourceTree,
		RegistryCount:  len(manifest.Registry),
		RegistrySHA256: callerRegistryDigest(manifest.Registry),
		Selected:       manifest.Selected,
		Reads:          reads,
		ReadCounts:     facts.ReadCounts,
		Semantic: callerPartitionSemantic{
			ResolveCuts: facts.Semantic[0], InitialSkips: facts.Semantic[1],
			ObjectCuts: facts.Semantic[2], CompletedInitialSkips: facts.Semantic[3],
		},
	})
}

func callerAliasProofManifest(t *testing.T, root, lookup, alias string) callerPartitionManifest {
	t.Helper()
	if !slices.Contains(callerIdentityAliasForms, alias) {
		t.Fatalf("unknown KANAME_CALLER_IDENTITY_ALIAS value %q", alias)
	}
	selector := "^" + regexp.QuoteMeta(t.Name()) + "$/^" + regexp.QuoteMeta(alias) + "$"
	if run := flag.Lookup("test.run"); run == nil || run.Value.String() != selector {
		t.Fatalf("alias proof requires exact -run %q", selector)
	}
	manifest := callerPartitionManifestFromEnv(t)
	if !slices.Equal(manifest.Selected, []string{lookup}) {
		t.Fatalf("alias proof manifest must select only %s", lookup)
	}
	ctx, cancel := callerFullTreeTestContext(t)
	defer cancel()
	if err := callerCheckPartitionSource(ctx, root, manifest); err != nil {
		t.Fatal(err)
	}
	registry, err := check.CallerIdentityRegisteredInventoryForTest(ctx, root, liveCallerDeclarations())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(registry, manifest.Registry) {
		t.Fatal("alias proof manifest does not match typed registration")
	}
	return manifest
}

func callerFinishAliasProof(t *testing.T, root string, manifest callerPartitionManifest, alias string) {
	t.Helper()
	ctx, cancel := callerFullTreeTestContext(t)
	defer cancel()
	if err := callerCheckPartitionSource(ctx, root, manifest); err != nil {
		t.Fatal(err)
	}
	callerPartitionOutput(t, "CALLER_IDENTITY_ALIAS", struct {
		Schema         int    `json:"schema"`
		SourceRevision string `json:"source_revision"`
		SourceTree     string `json:"source_tree"`
		RegistrySHA256 string `json:"registry_sha256"`
		AliasCase      string `json:"alias_case"`
	}{callerPartitionSchema, manifest.SourceRevision, manifest.SourceTree, callerRegistryDigest(manifest.Registry), alias})
}

func callerPartitionManifestFromEnv(t *testing.T) callerPartitionManifest {
	t.Helper()
	manifestPath := os.Getenv("KANAME_CALLER_IDENTITY_MANIFEST")
	if manifestPath == "" {
		t.Fatal("KANAME_CALLER_IDENTITY_MANIFEST is required")
	}
	manifest, err := callerReadPartitionManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

func callerRequireExactPartitionRun(t *testing.T) {
	t.Helper()
	run := flag.Lookup("test.run")
	if run == nil || run.Value.String() != "^"+t.Name()+"$" {
		t.Skip("requires an exact -run selection")
	}
}

func callerPartitionOutput(t *testing.T, marker string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s", marker, data)
}

func callerRegistryDigest(registry []string) string {
	digest := sha256.Sum256([]byte(strings.Join(registry, "\n") + "\n"))
	return hex.EncodeToString(digest[:])
}

func callerReadPartitionManifest(path string) (callerPartitionManifest, error) {
	var manifest callerPartitionManifest
	file, err := os.Open(path)
	if err != nil {
		return manifest, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return manifest, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return manifest, fmt.Errorf("manifest must contain exactly one JSON object")
	}
	if manifest.Schema != callerPartitionSchema || len(manifest.Registry) == 0 || !slices.IsSorted(manifest.Registry) || len(manifest.Selected) == 0 {
		return manifest, fmt.Errorf("invalid manifest schema, registry order, or empty selection")
	}
	for i, rpc := range manifest.Registry {
		if rpc == "" || (i > 0 && manifest.Registry[i-1] == rpc) {
			return manifest, fmt.Errorf("empty or duplicate registry entry: %q", rpc)
		}
	}
	slices.Sort(manifest.Selected)
	for i, rpc := range manifest.Selected {
		if _, present := slices.BinarySearch(manifest.Registry, rpc); !present || (i > 0 && manifest.Selected[i-1] == rpc) {
			return manifest, fmt.Errorf("unregistered or duplicate selected RPC: %q", rpc)
		}
	}
	return manifest, nil
}

func callerCheckPartitionSource(ctx context.Context, root string, manifest callerPartitionManifest) error {
	git := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks"}, args...)...)
		cmd.Dir = root
		cmd.Env = gitenv.Env()
		return cmd.Output()
	}
	ids, err := git("rev-parse", "HEAD", "HEAD^{tree}")
	if err != nil {
		return fmt.Errorf("read source revision and tree: %w", err)
	}
	if !slices.Equal(strings.Fields(string(ids)), []string{manifest.SourceRevision, manifest.SourceTree}) {
		return fmt.Errorf("manifest source revision or tree differs from the checkout")
	}
	status, err := git("status", "--porcelain=v1", "--untracked-files=all")
	if err != nil {
		return fmt.Errorf("read source worktree status: %w", err)
	}
	if len(status) != 0 {
		return fmt.Errorf("partition requires a clean source checkout")
	}
	return nil
}
