// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

const registrationBeforeVersion = "2026-11-27T00:00:00Z"
const registrationAfterVersion = "2026-11-27T01:00:00Z"

func registrationSemanticProgramFixture(t *testing.T) (domain.ResourceRef, service.RelationTuple, registrationSemanticProgram) {
	t.Helper()
	var program registrationSemanticProgram
	require.NoError(t, json.Unmarshal([]byte(`{
 "before": {
  "mirror": {"object_type":"registry.repository","object_id":"r","parent_project_id":"prj_a---------------","parent_account_id":"acc_a---------------","labels":{"team":"old"},"access_labels":{"team":"protected"},"source_version":"2026-11-27T00:00:00+00:00"},
  "edges":[{"object_type":"registry_repository","object_id":"r","parent_type":"registry","parent_id":"p","depth":1}],
  "scopes":[{"object_type":"registry_repository","object_id":"r","project_id":"prj_a---------------","account_id":"acc_a---------------"}],
  "binding":null,"pointers":[],"receipts":[],
  "facts":[{"object_type":"registry_repository","object_id":"r","relation":"owner","subject":"user:usr_target----------","condition_name":"","condition_params":{}}]
 },
 "after": {
  "mirror": {"object_type":"registry.repository","object_id":"r","parent_project_id":"prj_a---------------","parent_account_id":"acc_a---------------","labels":{"team":"old"},"access_labels":{"team":"protected"},"source_version":"2026-11-27T01:00:00+00:00"},
  "edges":[{"object_type":"registry_repository","object_id":"r","parent_type":"registry","parent_id":"p","depth":1}],
  "scopes":[{"object_type":"registry_repository","object_id":"r","project_id":"prj_a---------------","account_id":"acc_a---------------"}],
  "binding":null,"pointers":[],"receipts":[]
 },
 "images":[], "fold_images":[]
}`), &program))
	root := domain.ResourceRef{Type: "registry.repository", ID: "r"}
	tuple := service.RelationTuple{Object: "registry_repository:r", Relation: "owner", User: "user:usr_target----------"}
	return root, tuple, program
}

func TestRegistrationSemanticProgramPreservesVersionOnlyAndStaleOrder(t *testing.T) {
	root, tuple, p := registrationSemanticProgramFixture(t)
	change, err := classifyRegistrationProgram(root, tuple, p)
	require.NoError(t, err)
	require.Zero(t, change)

	p.After = p.Before.registrationProgramProjection
	change, err = classifyRegistrationProgram(root, tuple, p)
	require.NoError(t, err)
	require.Zero(t, change)

	p.After.Pointers = nil
	_, err = classifyRegistrationProgram(root, tuple, p)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}

func TestRegistrationSemanticProgramDistinguishesProjectionFromAuthority(t *testing.T) {
	t.Run("new owner receipt with unchanged mirror and standing fact", func(t *testing.T) {
		root, tuple, p := registrationSemanticProgramFixture(t)
		active, versionless, invalidation := true, false, ""
		p.After.Receipts = append(p.After.Receipts, registrationProgramReceipt{
			registrationProgramCoordinate: registrationProgramCoordinate{Type: "registry_repository", ID: "r"},
			Kind:                          domain.RegistrationOwnerReceipt, Module: "registry", CatalogType: root.Type,
			Relation: "owner", SubjectType: domain.SubjectTypeUser, SubjectID: "usr_target----------",
			Scopes: []domain.ContainerScope{{Registered: true, AccountID: "acc_a---------------", ProjectID: "prj_a---------------"}},
			Active: &active, Versionless: &versionless, Invalidation: &invalidation, Version: registrationAfterVersion, Receipt: 1,
		})
		got, err := classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Equal(t, registrationReceiptEffect, got)

		before := p.After.Receipts[0]
		before.Version = registrationBeforeVersion
		p.Before.Receipts = append(p.Before.Receipts, before)
		got, err = classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Zero(t, got)

		p.Before.Receipts[0].Version = registrationAfterVersion
		got, err = classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Equal(t, registrationReceiptEffect, got, "mirror version can make an existing receipt eligible")
	})

	t.Run("new folded owner fact with unchanged mirror", func(t *testing.T) {
		root, tuple, p := registrationSemanticProgramFixture(t)
		p.Before.Facts = p.Before.Facts[:0]
		required := true
		p.FoldImages = append(p.FoldImages, registrationProgramImage{
			Table: "relation_fact", Operation: "INSERT", Required: &required, Old: json.RawMessage(`null`),
			New: json.RawMessage(`{"object_type":"registry_repository","object_id":"r","relation":"owner","subject":"user:usr_target----------","condition_name":"","condition_params":{}}`),
		})
		got, err := classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Equal(t, registrationFactEffect, got)
	})

	t.Run("named pointer with standing fact", func(t *testing.T) {
		root, tuple, p := registrationSemanticProgramFixture(t)
		tuple.Relation, tuple.User = "link", "registry:other"
		p.Before.Facts[0].Relation, p.Before.Facts[0].Subject = tuple.Relation, tuple.User
		active, versionless := true, false
		p.After.Pointers = append(p.After.Pointers, registrationProgramPointer{
			registrationProgramCoordinate: registrationProgramCoordinate{Type: "registry_repository", ID: "r"},
			Module:                        "registry", Relation: tuple.Relation, Subject: tuple.User, Active: &active, Versionless: &versionless,
		})
		got, err := classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Equal(t, registrationPointerEffect, got)
	})

	t.Run("normal, protected and topology projection", func(t *testing.T) {
		root, tuple, p := registrationSemanticProgramFixture(t)
		var mirror registrationProgramMirror
		require.NoError(t, json.Unmarshal(p.After.Mirror, &mirror))
		mirror.Labels["team"] = "today"
		mirror.AccessLabels["team"] = "protected-today"
		encoded, err := json.Marshal(mirror)
		require.NoError(t, err)
		p.After.Mirror = encoded
		p.After.Edges[0].ID = "other"
		got, err := classifyRegistrationProgram(root, tuple, p)
		require.NoError(t, err)
		require.Equal(t, registrationProjectionEffect|registrationTopologyEffect, got)
	})
}
