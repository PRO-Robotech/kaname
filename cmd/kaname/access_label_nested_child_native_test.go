// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestAccessLabelsNestedChildSelectorTwoNativeReplicas(t *testing.T) {
	const roleName = "registry.protected_repository_reader"
	parentMatch := map[string]string{"team": "before"}
	childMatch := map[string]string{"channel": "stable", "verified": "yes"}
	role := nestedManifestReaderRole(roleName, parentMatch["team"])
	rule := role["rules"].([]any)[0].(map[string]any)
	rule["children"].([]any)[0].(map[string]any)["matchAccessLabels"] = childMatch

	s, roles := startNestedReplicaSceneWithOptions(t, 1, "nested-al08", nestedReplicaOptions{
		scopeControls: true,
		definitions: []kanamepg.AccessLabelDeclaration{
			{Module: "registry", Resource: "repositories", Key: "channel", Values: []string{"stable", "edge"}},
			{Module: "registry", Resource: "repositories", Key: "verified", Values: []string{"yes", "no"}},
		},
	}, role)
	ctx := s.f.given.ctx
	parentPath := s.metadataPath()
	childPath := nestedMetadataPath("registry.repositories", s.repository)

	// Both ordinary maps keep the full selection throughout the mismatching cases.
	// An already registered child takes the public metadata path with exact Apply.
	setInitial := func(path string, labels map[string]string) {
		t.Helper()
		s.mutate(t, http.MethodPatch, path, map[string]any{
			"updateMask": "labels,accessLabels", "labels": labels, "accessLabels": labels,
		})
	}
	setInitial(childPath, childMatch)
	neighborStages := []struct {
		stage string
		pair  nestedRegistryPair
	}{{"other_registry_child", s.neighbor}, {"other_account_child", s.foreign}}
	metadata := map[string]nestedChildSelectorMetadata{}
	for _, neighbor := range neighborStages {
		pair := neighbor.pair
		neighborParent := nestedMetadataPath("registry.registries", pair.registry)
		neighborChild := nestedMetadataPath("registry.repositories", pair.repository)
		setInitial(neighborParent, parentMatch)
		setInitial(neighborChild, childMatch)
		metadata[neighbor.stage] = nestedChildSelectorMetadata{
			Parent: s.requireSelectorMetadata(t, neighborParent, "registry.registries", pair.registry, parentMatch, parentMatch),
			Child:  s.requireSelectorMetadata(t, neighborChild, "registry.repositories", pair.repository, childMatch, childMatch),
		}
	}

	s.requireManifestChildSelector(t, roles[roleName], parentMatch, childMatch)
	roleRejection := s.requirePublicRoleRejectsChildren(t, parentMatch, childMatch)

	s.controlBinding = s.grant(t, roles["registry.reader"], s.controls)
	parentObject := map[string]string{"type": "registry_registry", "id": s.registry}
	reader := "user:" + s.subjects[0]
	observation := map[string]nestedDecision{}
	parentChecks := map[string]nestedCheck{}
	observe := func(stage string, parentAccess, childAccess map[string]string, parentAllowed, childAllowed bool) {
		t.Helper()
		s.awaitChildSelectorProjection(t, stage, parentAllowed, childAllowed)
		metadata[stage] = nestedChildSelectorMetadata{
			Parent: s.requireSelectorMetadata(t, parentPath, "registry.registries", s.registry, parentMatch, parentAccess),
			Child:  s.requireSelectorMetadata(t, childPath, "registry.repositories", s.repository, childMatch, childAccess),
		}
		check := s.transferCheck(t, ctx, parentObject, "registry.registries.get", "v_get", reader, s.readerBearer, time.Time{})
		require.Equal(t, parentAllowed, check.Allowed, "%s: Check родительского реестра", stage)
		parentChecks[stage] = check
		observation[stage] = s.decision(t, ctx, childAllowed, false, time.Time{})
	}
	observe("before_grant", parentMatch, childMatch, false, false)
	s.binding = s.grant(t, roles[roleName], s.subjects)
	require.NotEqual(t, s.binding, s.controlBinding)
	observe("both_match", parentMatch, childMatch, true, true)
	for _, neighbor := range neighborStages {
		object := map[string]string{"type": "registry_registry", "id": neighbor.pair.registry}
		check := s.transferCheck(t, ctx, object, "registry.registries.get", "v_get", reader, s.readerBearer, time.Time{})
		require.False(t, check.Allowed, "независимый реестр %s", neighbor.pair.registry)
		parentChecks[neighbor.stage] = check
		observation[neighbor.stage] = s.repositoryDecision(t, ctx, neighbor.pair.repository, nil, false, false, time.Time{})
	}

	setAccess := func(path string, labels map[string]string) {
		t.Helper()
		s.mutate(t, http.MethodPatch, path, map[string]any{"updateMask": "accessLabels", "accessLabels": labels})
	}
	parentMismatch := map[string]string{"team": "after"}
	setAccess(parentPath, parentMismatch)
	observe("parent_mismatch", parentMismatch, childMatch, false, false)
	setAccess(parentPath, parentMatch)
	observe("parent_restored", parentMatch, childMatch, true, true)

	channelMismatch := map[string]string{"channel": "edge", "verified": "yes"}
	setAccess(childPath, channelMismatch)
	observe("child_channel_mismatch", parentMatch, channelMismatch, true, false)
	setAccess(childPath, childMatch)
	observe("child_channel_restored", parentMatch, childMatch, true, true)

	verifiedMismatch := map[string]string{"channel": "stable", "verified": "no"}
	setAccess(childPath, verifiedMismatch)
	observe("child_verified_mismatch", parentMatch, verifiedMismatch, true, false)
	setAccess(childPath, childMatch)
	observe("child_verified_restored", parentMatch, childMatch, true, true)

	s.writeObservation(t, "access-label-nested-child-observations.json", map[string]any{
		"scenario": "access-label-nested-child-selector-two-replicas", "schema_version": 1,
		"binding": s.binding, "control_binding": s.controlBinding, "manifest_role": roles[roleName],
		"neighbor_repository": s.neighbor.repository, "foreign_repository": s.foreign.repository,
		"public_role_create_rejected": true, "public_role_create_rejection": roleRejection,
		"sequence": observation, "parent_checks": parentChecks, "metadata": metadata,
	})
}

func (s *nestedReplicaScene) requireManifestChildSelector(t *testing.T, roleID string, parentMatch, childMatch map[string]string) {
	t.Helper()
	var raw json.RawMessage
	code, err := s.reader.wire.JSON(s.f.given.ctx, http.MethodGet, "/iam/v1/roles/"+url.PathEscape(roleID), s.f.operator.Bearer(), nil, &raw)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	var role iamv1.Role
	require.NoError(t, protojson.Unmarshal(raw, &role))
	require.Equal(t, roleID, role.GetId())
	require.Len(t, role.GetRules(), 1)
	rule := role.GetRules()[0]
	require.Equal(t, "registry", rule.GetModule())
	require.Equal(t, []string{"registries"}, rule.GetResources())
	require.Equal(t, parentMatch, rule.GetMatchAccessLabels())
	require.Empty(t, rule.GetMatchLabels())
	require.Len(t, rule.GetChildren(), 1)
	child := rule.GetChildren()[0]
	require.Equal(t, []string{"repositories"}, child.GetResources())
	require.Equal(t, childMatch, child.GetMatchAccessLabels())
	require.Empty(t, child.GetMatchLabels())
}

func (s *nestedReplicaScene) requirePublicRoleRejectsChildren(t *testing.T, parentMatch, childMatch map[string]string) map[string]int {
	t.Helper()
	const name = "al08_public_nested_role"
	ctx, bearer := s.f.given.ctx, s.f.operator.Bearer()
	query := url.Values{"accountId": {s.account}, "filter": {`name = "` + name + `"`}}
	requireAbsent := func() {
		t.Helper()
		var page struct {
			Roles         []json.RawMessage
			NextPageToken string
		}
		code, err := s.reader.wire.JSON(ctx, http.MethodGet, "/iam/v1/roles?"+query.Encode(), bearer, nil, &page)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		require.Empty(t, page.Roles)
		require.Empty(t, page.NextPageToken)
	}
	requireAbsent()

	var response struct {
		ID, Message string
		Code        int
	}
	code, err := s.writer.wire.JSON(ctx, http.MethodPost, "/iam/v1/roles", bearer, map[string]any{
		"name": name, "definitionTier": map[string]string{"tierType": "iam.account", "tierId": s.account},
		"rules": []any{map[string]any{
			"module": "registry", "resources": []string{"registries"}, "verbs": []string{"get", "list"},
			"matchAccessLabels": parentMatch,
			"children": []any{map[string]any{
				"resources": []string{"repositories"}, "verbs": []string{"get", "list"}, "matchAccessLabels": childMatch,
			}},
		}},
	}, &response)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, int(codes.InvalidArgument), response.Code)
	require.Contains(t, response.Message, "Illegal argument children (nested rules are declared by a module manifest)")
	require.Empty(t, response.ID)
	requireAbsent()
	return map[string]int{"http": code, "grpc": response.Code}
}

type nestedChildSelectorMetadata struct {
	Parent nestedSelectorMetadata `json:"parent"`
	Child  nestedSelectorMetadata `json:"child"`
}

type nestedSelectorMetadata struct {
	ResourceType string            `json:"resourceType"`
	ResourceID   string            `json:"resourceId"`
	Labels       map[string]string `json:"labels"`
	AccessLabels map[string]string `json:"accessLabels"`
}

func (s *nestedReplicaScene) requireSelectorMetadata(t *testing.T, path, resourceType, id string, labels, accessLabels map[string]string) nestedSelectorMetadata {
	t.Helper()
	var state nestedSelectorMetadata
	code, err := s.reader.wire.JSON(s.f.given.ctx, http.MethodGet, path, s.f.operator.Bearer(), nil, &state)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, path)
	require.Equal(t, resourceType, state.ResourceType)
	require.Equal(t, id, state.ResourceID)
	require.Equal(t, labels, state.Labels, path)
	require.Equal(t, accessLabels, state.AccessLabels, path)
	return state
}

// These reads wait for both roots to settle and identify the exact binding
// behind each assertion. Check and ListSubjects exercise the second TLS process.
func (s *nestedReplicaScene) awaitChildSelectorProjection(t *testing.T, stage string, parentAllowed, childAllowed bool) {
	t.Helper()
	ctx := s.f.given.ctx
	reader := "user:" + s.subjects[0]
	controlSubjects := make([]string, 0, len(s.controls))
	for _, id := range s.controls {
		controlSubjects = append(controlSubjects, "user:"+id)
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		read, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var ready, parent, child, physicalChild bool
		var controls int
		require.NoError(c, s.f.given.pool.QueryRow(read, `
 SELECT NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
  WHERE (root_type,root_id) IN (('registry.registries',$1),('registry.repositories',$2))),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
  WHERE binding_id=$3 AND (member_object_type,member_object_id)=('registry.registries',$1)
  AND object='registry_registry:'||$1 AND relation='v_get' AND fga_user=$4),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
  WHERE binding_id=$3 AND (member_object_type,member_object_id)=('registry.repositories',$2)
  AND object='registry_repository:'||$2 AND relation='v_get' AND fga_user=$4),
 EXISTS(SELECT FROM ONLY kaname.relation_fact
  WHERE (object_type,object_id,relation,subject)=('registry_repository',$2,'viewer',$4)),
 (SELECT count(DISTINCT fga_user) FROM ONLY kaname.access_binding_emitted_tuples
  WHERE binding_id=$5 AND (member_object_type,member_object_id)=('registry.repositories',$2)
  AND object='registry_repository:'||$2 AND relation='v_get' AND fga_user=ANY($6::text[]))`,
			s.registry, s.repository, s.binding, reader, s.controlBinding, controlSubjects).
			Scan(&ready, &parent, &child, &physicalChild, &controls))
		assert.True(c, ready)
		assert.Equal(c, parentAllowed, parent)
		assert.Equal(c, childAllowed, child)
		assert.Equal(c, childAllowed, physicalChild)
		assert.Equal(c, len(s.controls), controls)
	}, 60*time.Second, 50*time.Millisecond, "проекция %s", stage)
}
