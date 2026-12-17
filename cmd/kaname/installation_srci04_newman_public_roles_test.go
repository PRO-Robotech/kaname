// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	srci04PublicChildInputEnv = "KANAME_SRCI04_PUBLIC_CHILD_INPUT"
	srci04PublicOrigin        = "https://localhost:9098"
	srci04PublicRunnerPath    = "../../tests/newman/scripts/run-rid-native.cjs"
	srci04RefusalLabel        = "srci04-refusal"
	srci04ReadsLabel          = "srci04-reads"
	srci08ControlsLabel       = "srci08-controls"
	srci08ControlsCaseID      = "IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID"
	srci04FollowupSHA256      = "059621018867ed4494e38d17927c74126cf90b2083e15953f885f46b839909e1"

	// SHA-256 of the historical admin ID, NUL, and historical viewer ID.
	// The production migration snapshot parser supplies both IDs on the host.
	srci04PredecessorPairSHA256 = "d15eefbd0a7f2a7e7374dad8a9c1826b493c56e9a926bf803a1a7f1688a59478"
)

var srci04PublicID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type srci04PublicNewmanProfile struct {
	label, caseID, collectionName, collectionSHA, collectionEnv, expectedEnv string
}

var srci04PublicNewmanProfiles = [...]srci04PublicNewmanProfile{
	{srci04RefusalLabel, srci04RefusalCaseID, "iam-role-srci04-refusal.postman_collection.json", srci04RefusalCollectionSHA256,
		"KANAME_SRCI04_REFUSAL_COLLECTION", "KANAME_SRCI04_REFUSAL_EXPECTED_IDENTITIES_FILE"},
	{srci04ReadsLabel, srci04RefusalCaseID, "iam-role-srci04-followup.postman_collection.json", srci04FollowupSHA256,
		"KANAME_SRCI04_FOLLOWUP_COLLECTION", "KANAME_SRCI04_FOLLOWUP_EXPECTED_IDENTITIES_FILE"},
	{srci08ControlsLabel, srci08ControlsCaseID, "iam-role-srci04-followup.postman_collection.json", srci04FollowupSHA256,
		"KANAME_SRCI04_FOLLOWUP_COLLECTION", "KANAME_SRCI04_FOLLOWUP_EXPECTED_IDENTITIES_FILE"},
}

func TestSRCI04NativePublicRoleCases(t *testing.T) {
	if os.Getenv("KANAME_SRCI04_PUBLIC_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires the isolated native SRCI-04 public role job")
	}
	t.Run("RestoredThroughFULL", func(t *testing.T) {
		admin := os.Getenv("KANAME_SRCI04_PREVIOUS_ADMIN_ROLE_ID")
		viewer := os.Getenv("KANAME_SRCI04_PREVIOUS_VIEWER_ROLE_ID")
		require.True(t, srci04ValidPredecessorPair(admin, viewer), "exact migration predecessor pair required")
		f := newSRCI04RestoredFullFixture(t, true)
		recipient := f.srci04RecipientID
		requireSRCI04Recipient(t, f, recipient)
		require.True(t, f.operator.UserID() == string(f.given.user) && f.operator.UserID() != recipient &&
			f.wire.PublicURL == srci04PublicOrigin, "verified restored FULL operator and separate fixture recipient required")
		t.Log("SRCI04_PUBLIC_PROGRESS recipient-ready")
		runSRCI04NewmanPublicRoleCases(t, f, map[string]any{
			"jwtRIDOperator":         f.operator.Bearer(),
			"systemAdminRolePrevId":  admin,
			"systemViewerRolePrevId": viewer,
			"userNOBId":              recipient,
		})
	})
}

func TestSRCI04NewmanOwnedPublicRoleChild(t *testing.T) {
	runOwnedNewmanChild(t, os.Getenv(srci04PublicChildInputEnv), ownedNewmanSRCI04)
}

func srci04KnownPublicCase(caseID string) bool {
	return caseID == srci04RefusalCaseID || caseID == srci08ControlsCaseID
}

func srci04PublicProfileForInput(in ridNewmanToolInput) (srci04PublicNewmanProfile, bool) {
	runner, err := filepath.Abs(srci04PublicRunnerPath)
	if err != nil || in.Script != runner || !srci04ValidPublicToolIdentities(in) ||
		in.PublicOrigin != srci04PublicOrigin || in.RequestPolicy != nil || !filepath.IsAbs(in.Evidence) ||
		!filepath.IsAbs(in.Collection) || !filepath.IsAbs(in.Node) || !filepath.IsAbs(in.Module) {
		return srci04PublicNewmanProfile{}, false
	}
	for _, profile := range srci04PublicNewmanProfiles {
		if in.CaseID == profile.caseID && in.CollectionSHA == profile.collectionSHA &&
			filepath.Base(in.Collection) == profile.collectionName && filepath.Base(in.Evidence) == "newman-"+profile.label {
			return profile, true
		}
	}
	return srci04PublicNewmanProfile{}, false
}

func srci04ValidPredecessorPair(admin, viewer string) bool {
	if !srci04PublicID.MatchString(admin) || !srci04PublicID.MatchString(viewer) {
		return false
	}
	pair := sha256.Sum256([]byte(admin + "\x00" + viewer))
	return hex.EncodeToString(pair[:]) == srci04PredecessorPairSHA256
}

func srci04PublicClientSecrets(variables map[string]any) ([]string, error) {
	bearer, bearerOK := variables["jwtRIDOperator"].(string)
	admin, adminOK := variables["systemAdminRolePrevId"].(string)
	viewer, viewerOK := variables["systemViewerRolePrevId"].(string)
	recipient, recipientOK := variables["userNOBId"].(string)
	if len(variables) != 4 || !bearerOK || bearer == "" || len(bearer) > 16<<10 ||
		!adminOK || !viewerOK || !srci04ValidPredecessorPair(admin, viewer) ||
		!recipientOK || !srci04PublicID.MatchString(recipient) {
		return nil, errors.New("invalid closed SRCI-04 public fixture variables")
	}
	return []string{bearer}, nil
}

func srci04ReadPublicExpected(path string) (ridNewmanExpected, error) {
	if !filepath.IsAbs(path) {
		return ridNewmanExpected{}, errors.New("an absolute SRCI-04 external identity file is required")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ridNewmanExpected{}, errors.New("SRCI-04 external identity file unavailable")
	}
	return ridNewmanReadExpectedFD(fd)
}

func runSRCI04NewmanPublicRoleCases(t *testing.T, f *installationNativeWorld, variables map[string]any) {
	t.Helper()
	bearers, err := srci04PublicClientSecrets(variables)
	require.NoError(t, err)
	runner, err := filepath.Abs(srci04PublicRunnerPath)
	require.NoError(t, err)
	in := ridNewmanToolInput{
		Node:         os.Getenv("KANAME_RID_NODE_BINARY"),
		Module:       os.Getenv("KANAME_RID_NEWMAN_MODULE"),
		Script:       runner,
		CA:           filepath.Join(f.session.Root, "pki", "ca.crt"),
		Cert:         filepath.Join(f.session.Root, "pki", "srv.crt"),
		Key:          filepath.Join(f.session.Root, "pki", "srv.key"),
		PublicOrigin: srci04PublicOrigin,
		RunID:        os.Getenv("KANAME_RID_RUN_ID"),
	}
	require.True(t, filepath.IsAbs(in.Node) && filepath.IsAbs(in.Module) && srci04RunIDPattern.MatchString(in.RunID),
		"absolute immutable SRCI-04 tools and a fresh run ID required")
	tree, err := ridNewmanTreeManifest(in.Module)
	require.NoError(t, err)
	in.NodeSHA = ridNewmanHash(t, in.Node)
	in.ScriptSHA = ridNewmanHash(t, in.Script)
	in.PackageSHA = ridNewmanHash(t, filepath.Join(in.Module, "package.json"))
	in.TreeSHA = tree.SHA
	in.TestExecutableSHA = ridNewmanHash(t, os.Args[0])

	var prepared [len(srci04PublicNewmanProfiles)]preparedOwnedNewmanRun
	for i, profile := range srci04PublicNewmanProfiles {
		phaseInput := in
		phaseInput.CaseID = profile.caseID
		phaseInput.Evidence = filepath.Join(f.session.Root, "newman-"+profile.label)
		phaseInput.Collection = os.Getenv(profile.collectionEnv)
		require.True(t, filepath.IsAbs(phaseInput.Collection) && filepath.Base(phaseInput.Collection) == profile.collectionName,
			"exact SRCI-04 collection filename required")
		phaseInput.CollectionSHA = ridNewmanHash(t, phaseInput.Collection)
		expected, err := srci04ReadPublicExpected(os.Getenv(profile.expectedEnv))
		require.NoError(t, err)
		_, valid := srci04PublicProfileForInput(phaseInput)
		require.True(t, valid && expected.Node == in.NodeSHA && expected.Runner == in.ScriptSHA &&
			expected.Tree == in.TreeSHA && expected.Collection == phaseInput.CollectionSHA && expected.Test == in.TestExecutableSHA,
			"exact SRCI-04 source and toolchain must match frozen identities")
		payload, err := json.Marshal(map[string]any{
			"ownRestBaseUrl":       in.PublicOrigin,
			"variables":            variables,
			"runId":                in.RunID,
			"testExecutableSHA256": in.TestExecutableSHA,
			"expectedIdentities":   expected,
			"requestPolicy":        nil,
		})
		require.True(t, err == nil && len(payload) <= 1<<20, "bounded private SRCI-04 input required")
		prepared[i] = preparedOwnedNewmanRun{input: phaseInput, tree: tree, payload: payload, bearers: bearers}
	}
	t.Log("SRCI04_PUBLIC_PROGRESS tools-verified")

	for i, profile := range srci04PublicNewmanProfiles {
		receipt := runPreparedOwnedNewman(t, f, profile.label, prepared[i], nil, nil, ownedNewmanSRCI04)
		switch profile.label {
		case srci04RefusalLabel:
			t.Log("SRCI04_PUBLIC_PROGRESS refusal-receipt")
		case srci04ReadsLabel:
			require.True(t, receipt.Counts.DeclaredRequests == 2 && receipt.Counts.Requests == 2 &&
				receipt.Counts.Assertions == 8, "SRCI-04 historical reads evidence incomplete")
			t.Log("SRCI04_PUBLIC_PROGRESS reads-receipt")
		case srci08ControlsLabel:
			requests := receipt.Counts.Requests
			require.True(t, receipt.Counts.DeclaredRequests == 7 && requests >= 7 && requests <= 107 &&
				receipt.Counts.Assertions == 18+requests-7, "SRCI-08 public controls evidence incomplete")
			t.Log("SRCI04_PUBLIC_PROGRESS controls-receipt")
		}
	}
}
