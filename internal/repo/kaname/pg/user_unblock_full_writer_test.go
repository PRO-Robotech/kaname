// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockWriterRequiresMatchingPublicationPin(t *testing.T) {
	ctx := t.Context()
	snapshot := authzsnapshot.Snapshot{
		Revision: 7, Digest: "digest", CatalogID: "catalog", ConfirmedAt: time.Now(),
		Plans: new(authzmodel.Plans), Facts: new(catalog.Facts),
	}
	pin := func(snapshot authzsnapshot.Snapshot) context.Context {
		t.Helper()
		pinned, err := authzsnapshot.WithContext(ctx, &snapshot)
		require.NoError(t, err)
		return context.WithoutCancel(pinned)
	}

	gen1 := &UserUnblockWriter{gen1: &userUnblockGen1Preparation{}}
	static := &UserUnblockWriter{full: &userUnblockFullProfile{}}
	published := &UserUnblockWriter{full: &userUnblockFullProfile{revision: snapshot.Revision, digest: snapshot.Digest, catalog: snapshot.CatalogID}}

	require.NoError(t, gen1.confirmRequestPin(ctx))
	require.NoError(t, static.confirmRequestPin(ctx))
	require.NoError(t, published.confirmRequestPin(pin(snapshot)))
	require.ErrorIs(t, gen1.confirmRequestPin(pin(snapshot)), authzsnapshot.ErrUnconfirmed)
	require.ErrorIs(t, static.confirmRequestPin(pin(snapshot)), authzsnapshot.ErrUnconfirmed)
	require.ErrorIs(t, published.confirmRequestPin(ctx), iamerr.ErrUnavailable)

	for name, change := range map[string]func(*authzsnapshot.Snapshot){
		"revision": func(s *authzsnapshot.Snapshot) { s.Revision++ },
		"digest":   func(s *authzsnapshot.Snapshot) { s.Digest += "-other" },
		"catalog":  func(s *authzsnapshot.Snapshot) { s.CatalogID += "-other" },
	} {
		t.Run(name, func(t *testing.T) {
			other := snapshot
			change(&other)
			require.ErrorIs(t, published.confirmRequestPin(pin(other)), authzsnapshot.ErrUnconfirmed)
		})
	}
}
