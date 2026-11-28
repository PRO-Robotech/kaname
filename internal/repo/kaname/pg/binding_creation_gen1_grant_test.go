// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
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
