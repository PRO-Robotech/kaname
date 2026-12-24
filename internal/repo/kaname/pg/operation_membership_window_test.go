// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestMembershipCommandBindsGrantWindowToAttempt(t *testing.T) {
	at := time.Unix(55000, 0).UTC()
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "user-a"}
	other := domain.Subject{Type: domain.SubjectTypeUser, ID: "user-b"}
	w := &authorityWriteTx{fence: authorityFence{decisionAt: at}}
	w.startAuthorityWindow(actor)
	proof := w.commandWindow
	require.ErrorIs(t, proof.seal(w, actor), kaname.ErrSourceUnconfirmed, "no witness")
	proof.observe(time.Time{})
	require.ErrorIs(t, proof.seal(w, other), kaname.ErrSourceUnconfirmed)
	require.ErrorIs(t, proof.seal(&authorityWriteTx{fence: w.fence}, actor), kaname.ErrSourceUnconfirmed)
	require.NoError(t, proof.seal(w, actor))
	require.Nil(t, proof.until, "an explicit unbounded witness")
	require.ErrorIs(t, proof.seal(w, actor), kaname.ErrSourceUnconfirmed)
	for _, intent := range []string{
		`{}`,
		`{"kind":"crud","command":"project.delete","actor":"user:user-b","input":"project-a"}`,
		`{"kind":"crud","command":"project.create","actor":"user:user-a","input":"project-a"}`,
		`{"kind":"other","command":"service_account.delete","actor":"user:user-a","input":"sa-a"}`,
	} {
		_, err := proof.claimDeleteBody(t.Context(), w, []byte(intent))
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	}

	w.startAuthorityWindow(actor)
	writer := &semanticAuthorityWriteTx{authorityWriteTx: w}
	_, err := proof.claimDeleteBody(t.Context(), w, []byte(`{"kind":"crud","command":"project.delete","actor":"user:user-a","input":"project-a"}`))
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "the current attempt owns a different proof")
	proof = w.commandWindow
	expiry := at.Add(time.Second)
	proof.observe(at.Add(time.Minute))
	require.ErrorIs(t, writer.ObserveGrantSources(other, at, &expiry), kaname.ErrSourceUnconfirmed)
	require.ErrorIs(t, writer.ObserveGrantSources(actor, at.Add(time.Second), &expiry), kaname.ErrSourceUnconfirmed)
	require.NoError(t, writer.ObserveGrantSources(actor, at, &expiry))
	expiry = expiry.Add(time.Hour)
	proof.confirm(nil)
	require.NoError(t, proof.seal(w, actor))
	require.Equal(t, at.Add(time.Second), *proof.until)
	require.ErrorIs(t, writer.ObserveGrantSources(actor, at, nil), kaname.ErrSourceUnconfirmed)

	w.startAuthorityWindow(actor)
	w.commandWindow.observe(at)
	require.ErrorIs(t, w.commandWindow.seal(w, actor), kaname.ErrSourceUnconfirmed, "the decision time is exclusive")

	w.startAuthorityWindow(actor)
	replaced := w.commandWindow
	replaced.confirm(nil)
	w.startAuthorityWindow(actor)
	require.ErrorIs(t, replaced.seal(w, actor), kaname.ErrSourceUnconfirmed)
}
