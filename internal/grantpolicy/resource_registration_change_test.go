// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/stretchr/testify/require"
)

func TestResourceRegistrationGrantUsesHeldRecipientAndExpiry(t *testing.T) {
	ctx := t.Context()
	bundle := metadataPolicyBundle(t)
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	soon, later := at.Add(time.Hour), at.Add(2*time.Hour)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_issuer"}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	other := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_other"}
	old, next := metadataPolicyImages()
	asksIssuer := errors.New("requires held issuer")
	w := metadataPolicyWriter{bundle: bundle, at: at, admit: asksIssuer}
	wanted := metadataPolicyBinding("new", recipient, map[string]string{"env": "new"})
	change := RegistrationGrantEffect{
		Binding: &wanted, SourceID: wanted.SourceID, Recipient: recipient, Scope: wanted.Scope,
		Delta: bundle.CompileMetadataDelta(wanted, old, next), ExpiresAt: &soon,
	}
	require.Empty(t, change.Delta.Before.Effects())
	require.NotEmpty(t, change.Delta.After.Effects())

	for _, tc := range []struct {
		name      string
		recipient domain.Subject
		expiresAt *time.Time
		pending   bool
		covered   bool
	}{
		{name: "same recipient unbounded", recipient: recipient, covered: true},
		{name: "same recipient expires later", recipient: recipient, expiresAt: &later, covered: true},
		{name: "different recipient", recipient: other},
		{name: "already expired", recipient: recipient, expiresAt: &at},
		{name: "other pending source", recipient: recipient, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := metadataPolicyBinding("previous", tc.recipient, nil)
			prior := RegistrationGrantEffect{
				Binding: &previous, SourceID: previous.SourceID, Recipient: previous.Recipient,
				Scope: previous.Scope, Delta: bundle.CompileMetadataDelta(previous, old, old),
				ExpiresAt: tc.expiresAt, Pending: tc.pending,
			}
			err := RequireResourceRegistrationGrant(ctx, w, actor, granteffect.NewProofBudget(), []RegistrationGrantEffect{prior, change})
			if tc.covered {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, asksIssuer)
			}
		})
	}

	t.Run("permanent new grant outlives previous access", func(t *testing.T) {
		previous := metadataPolicyBinding("previous", recipient, nil)
		prior := RegistrationGrantEffect{
			Binding: &previous, SourceID: previous.SourceID, Recipient: previous.Recipient,
			Scope: previous.Scope, Delta: bundle.CompileMetadataDelta(previous, old, old), ExpiresAt: &later,
		}
		permanent := change
		permanent.ExpiresAt = nil
		require.ErrorIs(t, RequireResourceRegistrationGrant(ctx, w, actor, granteffect.NewProofBudget(),
			[]RegistrationGrantEffect{prior, permanent}), asksIssuer)
	})

	t.Run("unknown change cannot use issuer operations", func(t *testing.T) {
		broken := change
		broken.Delta = granteffect.MetadataDelta{}
		require.ErrorIs(t, RequireResourceRegistrationGrant(ctx, w, actor, granteffect.NewProofBudget(),
			[]RegistrationGrantEffect{broken}), iamerr.ErrUnavailable)
		broken = change
		broken.Scope = domain.ScopeAnchor{Type: "project", ID: "prj_other"}
		require.ErrorIs(t, RequireResourceRegistrationGrant(ctx, w, actor, granteffect.NewProofBudget(),
			[]RegistrationGrantEffect{broken}), iamerr.ErrUnavailable)
	})
}
