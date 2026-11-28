// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationClusterAdminSources(t *testing.T) {
	const firstID, secondID = "cag_00000000000000001", "cag_00000000000000002"
	const cluster = domain.ClusterSingletonID
	issued := time.Date(2000, 1, 10, 12, 0, 0, 0, time.UTC)
	expired := issued.Add(time.Hour)
	user := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-example---------"}
	machine := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-example---------"}
	other := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-other-----------"}
	grantRow := func(id string, subject domain.Subject, until any) map[string]any {
		return map[string]any{"id": id, "cluster_id": cluster, "subject_type": subject.Type, "subject_id": subject.ID,
			"granted_by": "bootstrap", "granted_at": issued, "granted_until": until}
	}
	foldedRow := func(subject domain.Subject) map[string]any {
		return map[string]any{"object_type": "cluster", "object_id": cluster, "relation": "system_admin",
			"subject": domain.FGASubjectRef(string(subject.Type), string(subject.ID)), "condition_name": "", "condition_params": map[string]any{}}
	}
	sourceKey := resourceSourceKey{kind: resourceSourceClusterFactHolders, typ: "cluster", id: cluster}
	factKey := resourceSourceKey{kind: resourceSourcePointerFacts, typ: "cluster", id: cluster}
	p := initialRegistrationCaptureFixture(t)
	c, err := p.captureInitialRegistrationLabels(t.Context())
	require.NoError(t, err)
	parentCaptureRows(t, p.parents, sourceKey, grantRow(firstID, user, nil), grantRow(secondID, machine, expired))
	parentCaptureRows(t, p.parents, factKey, foldedRow(machine), foldedRow(other))
	grants, orphanFacts, err := c.clusterAdminSources(t.Context(), granteffect.NewProofBudget())
	require.NoError(t, err)
	require.Len(t, grants, 2)
	require.Equal(t, user, grants[0].source.Recipient)
	require.Equal(t, "cluster_admin:"+firstID, grants[0].source.SourceID)
	require.Nil(t, grants[0].expiresAt)
	require.False(t, grants[0].folded)
	require.Equal(t, machine, grants[1].source.Recipient)
	require.Equal(t, "cluster_admin:"+secondID, grants[1].source.SourceID)
	require.Equal(t, &expired, grants[1].expiresAt)
	require.True(t, grants[1].folded)
	require.Equal(t, map[domain.Subject]bool{other: true}, orphanFacts)

	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"missing nullable expiry", func(g map[string]any) { delete(g, "granted_until") }},
		{"infinite expiry", func(g map[string]any) { g["granted_until"] = "infinity" }},
		{"expiry equals issuance", func(g map[string]any) { g["granted_until"] = issued }},
		{"missing issue timestamp", func(g map[string]any) { delete(g, "granted_at") }},
		{"foreign cluster", func(g map[string]any) { g["cluster_id"] = "other" }},
		{"malformed grant id", func(g map[string]any) { g["id"] = "other" }},
		{"group recipient", func(g map[string]any) { g["subject_type"] = "group" }},
		{"userset recipient", func(g map[string]any) { g["subject_id"] = "group#member" }},
		{"missing grantor", func(g map[string]any) { delete(g, "granted_by") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := grantRow(secondID, machine, nil)
			tc.edit(row)
			parentCaptureRows(t, p.parents, sourceKey, grantRow(firstID, user, nil), row)
			out, residual, err := c.clusterAdminSources(t.Context(), granteffect.NewProofBudget())
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, out)
			require.Nil(t, residual)
		})
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"conditional folded tuple", func(f map[string]any) { f["condition_name"] = "expires_at" }},
		{"missing folded parameters", func(f map[string]any) { delete(f, "condition_params") }},
		{"extra folded parameters", func(f map[string]any) { f["condition_params"] = map[string]any{"until": expired} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := foldedRow(machine)
			tc.edit(f)
			parentCaptureRows(t, p.parents, factKey, foldedRow(user), f)
			parentCaptureRows(t, p.parents, sourceKey, grantRow(firstID, user, nil), grantRow(secondID, machine, nil))
			out, residual, err := c.clusterAdminSources(t.Context(), granteffect.NewProofBudget())
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, out)
			require.Nil(t, residual)
		})
	}
	t.Run("no partial result after work exhaustion or absent census", func(t *testing.T) {
		work := granteffect.NewProofBudget()
		require.True(t, work.Charge(granteffect.MaxSteps))
		out, residual, err := c.clusterAdminSources(t.Context(), work)
		require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
		require.Nil(t, out)
		require.Nil(t, residual)
		delete(c.source.entries, sourceKey)
		out, residual, err = c.clusterAdminSources(t.Context(), granteffect.NewProofBudget())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, out)
		require.Nil(t, residual)
	})
}
