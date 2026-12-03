// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

type protectedBindingGrantWriter struct {
	kaname.SemanticAuthorityWriter
	bundleReads int
	fenceReads  int
}

func (w *protectedBindingGrantWriter) AuthorityFence() kaname.AuthorityFence {
	w.fenceReads++
	return authorityFence{decisionAt: time.Unix(1, 0)}
}

func (w *protectedBindingGrantWriter) SemanticBundle() *granteffect.Bundle {
	w.bundleReads++
	return nil
}

func TestGen1BindingCreationGrantRefusalStopsSignedCommand(t *testing.T) {
	for _, tc := range []struct {
		name      string
		checkOnly bool
	}{
		{"admission", true},
		{"worker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validated := false
			command := enrolledBindingCreateAttempt{
				validate: func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error {
					validated = true
					return iamerr.ErrFailedPrecondition
				},
			}
			w := &protectedBindingGrantWriter{}
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr00000000000000001"}
			proposal := domain.AccessBinding{ID: "acb00000000000000001", RoleID: "rol00000000000000001",
				AccessLabels: domain.Labels{"visibility": "shared"}, Subjects: []domain.Subject{actor}}
			err := command.apply(context.Background(), nil, w, proposal, domain.Role{ID: proposal.RoleID}, actor, tc.checkOnly)
			require.ErrorIs(t, err, iamerr.ErrUnavailable)
			require.Equal(t, 1, w.bundleReads)
			require.Zero(t, w.fenceReads)
			require.False(t, validated)
			require.Empty(t, command.created.ID)
		})
	}
}

func TestBindingSequenceInputUsesCanonicalSubjectOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		labels domain.Labels
	}{
		{name: "ordinary"},
		{name: "protected", labels: domain.Labels{"visibility": "shared"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "actor"}
			b := domain.AccessBinding{
				ID: "binding", AccessLabels: tc.labels,
				Target: domain.AccessTarget{AllInScope: true},
				Subjects: []domain.Subject{
					{Type: domain.SubjectTypeUser, ID: "z-first"},
					{Type: domain.SubjectTypeGroup, ID: "a-second"},
					{Type: domain.SubjectTypeServiceAccount, ID: "m-third"},
				},
			}
			mode, raw, err := bindingSequenceInput(b, actor, kaname.SourceReadCost{}, nil, true, false)
			require.NoError(t, err)
			require.Equal(t, "create", mode)
			var input struct {
				SubjectID   string              `json:"subject_id"`
				SubjectType string              `json:"subject_type"`
				Subjects    []map[string]string `json:"subjects"`
			}
			require.NoError(t, json.Unmarshal(raw, &input))
			require.Equal(t, "z-first", input.SubjectID)
			require.Equal(t, "user", input.SubjectType)
			require.Equal(t, []map[string]string{
				{"type": "user", "id": "z-first"},
				{"type": "group", "id": "a-second"},
				{"type": "service_account", "id": "m-third"},
			}, input.Subjects)
		})
	}
}

func TestBindingSequenceInputRequiresValidCanonicalSet(t *testing.T) {
	primary := domain.Subject{Type: domain.SubjectTypeUser, ID: "first"}
	for _, tc := range []struct {
		name     string
		subjects []domain.Subject
	}{
		{name: "projection_only"},
		{name: "duplicate", subjects: []domain.Subject{primary, primary}},
		{name: "invalid_later_subject", subjects: []domain.Subject{primary, {Type: domain.SubjectTypeGroup}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := domain.AccessBinding{
				ID: "binding", SubjectType: primary.Type, SubjectID: primary.ID, Subjects: tc.subjects,
				Target: domain.AccessTarget{AllInScope: true},
			}
			mode, raw, err := bindingSequenceInput(b, primary, kaname.SourceReadCost{}, nil, true, false)
			require.Error(t, err)
			require.Empty(t, mode)
			require.Nil(t, raw)
		})
	}
}
