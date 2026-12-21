// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

const (
	publishedFullPositiveChildInputEnv = "KANAME_PUBLISHED_FULL_POSITIVE_CHILD_INPUT"
	publishedFullPositiveChildEntry    = "TestPublishedFullPositiveNewmanOwnedChild"
	publishedFullPositiveCaseID        = "IAM-PUBLISHED-FULL-POSITIVE"
	publishedFullPositiveLabel         = "published-full-positive"
	publishedFullPositiveOrigin        = "https://localhost:9098"
	publishedFullPositiveCollection    = "../../tests/newman/collections/owned/iam-published-full-positive.postman_collection.json"
	publishedFullPositiveCollectionSHA = "2fec09965b17aa0a29fd778f9bff8fc1f68e9be6b28315fe167151997d0a90a4"
	publishedFullPositiveRunner        = "../../tests/newman/scripts/run-rid-native.cjs"
	publishedFullPositiveChildID       = "public-parent/candidate"
)

func TestPublishedFullPositiveNewman(t *testing.T) {
	if testing.Short() || os.Getenv("KANAME_PUBLISHED_FULL_POSITIVE_ACCEPTANCE") != "1" {
		t.Skip("requires the isolated Published FULL native Newman job")
	}
	t.Run("PublishedFULL", func(t *testing.T) {
		prepared := prepareNativeChildRegistration(t, true, false)
		f, scene := prepared.world, prepared.scenes[0]
		require.Equal(t, publishedFullPositiveChildID, scene.child)

		ctx := f.given.ctx
		var candidateExists bool
		require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM kaname.authority_child_creation
 WHERE child_type='registry.childProbeChildren' AND child_id=$1)`, scene.child).Scan(&candidateExists))
		require.False(t, candidateExists, "Published FULL Child must be freshly registered by Newman")

		runPublishedFullPositiveNewman(t, f, scene.child)
		require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT source_version FROM kaname.authority_child_creation
 WHERE child_type='registry.childProbeChildren' AND child_id=$1 AND user_id=$2`,
			scene.child, f.operator.UserID()).Scan(&scene.version))
		requireNativeRegisteredChild(t, f, scene)
		activateNativeChildPublication(t, f)
	})
}

func TestPublishedFullPositiveNewmanOwnedChild(t *testing.T) {
	runOwnedNewmanChild(t, os.Getenv(publishedFullPositiveChildInputEnv), ownedNewmanPublishedFull)
}

func publishedFullPositiveProfileForInput(in ridNewmanToolInput) bool {
	collection, collectionErr := filepath.Abs(publishedFullPositiveCollection)
	runner, runnerErr := filepath.Abs(publishedFullPositiveRunner)
	return collectionErr == nil && runnerErr == nil &&
		in.CaseID == publishedFullPositiveCaseID && in.Collection == collection &&
		in.CollectionSHA == publishedFullPositiveCollectionSHA && in.Script == runner &&
		in.PublicOrigin == publishedFullPositiveOrigin && in.RequestPolicy == nil &&
		filepath.IsAbs(in.Evidence) && filepath.Base(in.Evidence) == "newman-"+publishedFullPositiveLabel &&
		filepath.IsAbs(in.Node) && filepath.IsAbs(in.Module) && srci04ValidPublicToolIdentities(in)
}

func publishedFullPositiveClientSecrets(variables map[string]any) ([]string, error) {
	bearer, bearerOK := variables["jwtRIDOperator"].(string)
	if len(variables) != 3 || !bearerOK || bearer == "" || len(bearer) > 16<<10 ||
		variables["publishedFullChildId"] != publishedFullPositiveChildID ||
		variables["publishedFullDocumentBase64"] != base64.StdEncoding.EncodeToString([]byte(replicaPublicationDocument)) {
		return nil, errors.New("invalid Published FULL public fixture variables")
	}
	return []string{bearer}, nil
}

func runPublishedFullPositiveNewman(t *testing.T, f *installationNativeWorld, childID string) {
	t.Helper()
	variables := map[string]any{
		"jwtRIDOperator":              f.operator.Bearer(),
		"publishedFullDocumentBase64": base64.StdEncoding.EncodeToString([]byte(replicaPublicationDocument)),
		"publishedFullChildId":        childID,
	}
	bearers, err := publishedFullPositiveClientSecrets(variables)
	require.NoError(t, err)
	collection, err := filepath.Abs(publishedFullPositiveCollection)
	require.NoError(t, err)
	runner, err := filepath.Abs(publishedFullPositiveRunner)
	require.NoError(t, err)
	in := ridNewmanToolInput{
		PublicOrigin: f.wire.PublicURL,
		Node:         os.Getenv("KANAME_RID_NODE_BINARY"),
		Module:       os.Getenv("KANAME_RID_NEWMAN_MODULE"),
		Collection:   collection,
		Script:       runner,
		CA:           filepath.Join(f.session.Root, "pki", "ca.crt"),
		Cert:         filepath.Join(f.session.Root, "pki", "srv.crt"),
		Key:          filepath.Join(f.session.Root, "pki", "srv.key"),
		CaseID:       publishedFullPositiveCaseID,
		Evidence:     filepath.Join(f.session.Root, "newman-"+publishedFullPositiveLabel),
		RunID:        os.Getenv("KANAME_RID_RUN_ID"),
	}
	require.True(t, filepath.IsAbs(in.Node) && filepath.IsAbs(in.Module) && srci04RunIDPattern.MatchString(in.RunID),
		"absolute Newman tools and a fresh Published FULL run ID required")
	expectedPath := os.Getenv("KANAME_RID_EXPECTED_IDENTITIES_FILE")
	require.True(t, filepath.IsAbs(expectedPath), "an absolute Published FULL identity file is required")
	fd, err := syscall.Open(expectedPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	expected, err := ridNewmanReadExpectedFD(fd)
	require.NoError(t, err)

	tree, err := ridNewmanTreeManifest(in.Module)
	require.NoError(t, err)
	in.TreeSHA = tree.SHA
	in.NodeSHA = ridNewmanHash(t, in.Node)
	in.ScriptSHA = ridNewmanHash(t, in.Script)
	in.CollectionSHA = ridNewmanHash(t, in.Collection)
	in.PackageSHA = ridNewmanHash(t, filepath.Join(in.Module, "package.json"))
	in.TestExecutableSHA = ridNewmanHash(t, os.Args[0])
	require.True(t, publishedFullPositiveProfileForInput(in) && expected.Node == in.NodeSHA &&
		expected.Runner == in.ScriptSHA && expected.Tree == in.TreeSHA &&
		expected.Collection == in.CollectionSHA && expected.Test == in.TestExecutableSHA,
		"Published FULL source and toolchain must match frozen identities")

	payload, err := json.Marshal(map[string]any{
		"ownRestBaseUrl":       in.PublicOrigin,
		"variables":            variables,
		"runId":                in.RunID,
		"testExecutableSHA256": in.TestExecutableSHA,
		"expectedIdentities":   expected,
		"requestPolicy":        nil,
	})
	require.True(t, err == nil && len(payload) <= 1<<20, "bounded private Published FULL input required")
	run := preparedOwnedNewmanRun{input: in, tree: tree, payload: payload, bearers: bearers}
	receipt := runPreparedOwnedNewman(t, f, publishedFullPositiveLabel, run, nil, nil, ownedNewmanPublishedFull)
	counts := receipt.Counts
	require.Equal(t, publishedFullPositiveCaseID, receipt.CaseID)
	require.True(t, counts.DeclaredRequests == 3 && counts.UniqueRequests == 3 && counts.Requests == 3 &&
		counts.Assertions == 7 && counts.Unanswered == 0 && counts.Failed == 0 && counts.Skipped == 0 &&
		counts.FailureCount == 0 && counts.WrongOrigin == 0 && counts.UnexpectedItems == 0 &&
		counts.EmptyAssertionRequests == 0 && len(counts.Missing) == 0,
		"Published FULL requires three answered requests and all seven assertions")

	// The session receives only a receipt. Match that exact operation to the
	// observed Plan on PRIMARY before checking the activated publication.
	seen := receipt.PublishedFullApply
	require.NotNil(t, seen)
	require.True(t, ids.IsValid(seen.OperationID, domain.PrefixOperationIAM))
	require.Regexp(t, "^sha256:[0-9a-f]{64}$", seen.PlanDigest)
	op, err := operations.NewRepo(f.given.pool, "kaname").Get(f.given.ctx, seen.OperationID)
	require.NoError(t, err)
	require.Equal(t, seen.OperationID, op.ID)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	require.Equal(t, "user", op.Principal.Type)
	require.Equal(t, f.operator.UserID(), op.Principal.ID)
	var meta iamv1.ApplyCatalogPublicationMetadata
	require.NotNil(t, op.Metadata)
	require.NoError(t, op.Metadata.UnmarshalTo(&meta))
	require.Equal(t, "erp", meta.Module)
	var applied iamv1.ApplyCatalogPublicationResponse
	require.NotNil(t, op.Response)
	require.NoError(t, op.Response.UnmarshalTo(&applied))
	require.Equal(t, int64(2), applied.ModelRevision)
	require.Equal(t, seen.PlanDigest, applied.ModelDigest)
}
