// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

type suspensionGate interface {
	LockActiveAccounts(context.Context, ...domain.AccountID) (bool, error)
}

// The owner stages A in a fixture. B must commit through the ordinary
// runtime writer while A is still open, even under strict enforcement.
func TestAccountSuspensionIsolatesSignedWriters(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.groups(id,account_id,name) VALUES('grp-suspension-a',$1,'group-a'),('grp-suspension-b',$2,'group-b')`, r.a, r.b)
	require.NoError(t, err)
	_, err = r.runtime.Exec(r.ctx, "UPDATE kaname.authority_account_access_state SET suspended=true,revision=1 WHERE account_id=$1", r.a)
	require.ErrorContains(t, err, "42501")
	r.strict(t)
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()

	write := func(id, gid, name string, allowed bool) {
		t.Helper()
		w, e := r.repo.ParticipantAuthorityWriter(ctx, r.intent(id))
		require.NoError(t, e)
		defer func() { _ = w.Rollback(ctx) }()
		require.Equal(t, kaname.AuthorityFenceAccounts, w.AuthorityFence().Mode())
		foreign := r.b
		if id == r.b {
			foreign = r.a
		}
		foreignOK, e := w.(suspensionGate).LockActiveAccounts(ctx, domain.AccountID(foreign))
		require.NoError(t, e)
		require.False(t, foreignOK)
		ok, e := w.(suspensionGate).LockActiveAccounts(ctx, domain.AccountID(id))
		require.NoError(t, e)
		require.Equal(t, allowed, ok)
		g, e := w.Groups().Get(ctx, domain.GroupID(gid))
		require.NoError(t, e)
		require.EqualValues(t, id, g.AccountID)
		g.Description = domain.Description(name)
		_, e = w.GroupsW().Update(ctx, g, []string{"description"})
		if !allowed {
			// Deliberately skip the cooperative admission result. A writer
			// already holding a signed fence still cannot commit the change.
			require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
			var stored string
			require.NoError(t, r.admin.QueryRow(ctx, "SELECT description FROM kaname.groups WHERE id=$1", gid).Scan(&stored))
			require.Equal(t, "before-a", stored)
			return
		}
		require.NoError(t, e)
		require.NoError(t, w.Commit(ctx))
		var got string
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT description FROM kaname.groups WHERE id=$1", gid).Scan(&got))
		require.Equal(t, name, got)
	}
	write(r.a, "grp-suspension-a", "before-a", true)
	write(r.b, "grp-suspension-b", "before-b", true)
	fixture, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = fixture.Rollback(ctx) }()
	in := r.intent(r.a)
	in.Kind = kaname.AuthorityResource
	r.enter(t, fixture, in, "participant")
	tag, err := fixture.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=true,revision=1 WHERE account_id=$1`, r.a)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	write(r.b, "grp-suspension-b", "while-a-open", true)
	require.NoError(t, fixture.Commit(ctx))
	write(r.a, "grp-suspension-a", "denied", false)
	write(r.b, "grp-suspension-b", "after-a", true)
}

func setGen1Suspension(t *testing.T, r protocolRig, account string, value bool) {
	t.Helper()
	tx, e := r.admin.Begin(r.ctx)
	require.NoError(t, e)
	defer func() { _ = tx.Rollback(r.ctx) }()
	in := r.intent(account)
	in.Kind = kaname.AuthorityResource
	r.enter(t, tx, in, "participant")
	tag, e := tx.Exec(r.ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND suspended<>$2`, account, value)
	require.NoError(t, e)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
}

// Only the fixture owner may set up a suspended account. Use full version
// 3 admission, including the publication's current model and catalog.
func setSuspensionFixture(t *testing.T, r protocolRig, account string, suspend bool, revision int64) {
	t.Helper()
	tx, e := r.admin.Begin(r.ctx)
	require.NoError(t, e)
	defer func() { _ = tx.Rollback(r.ctx) }()
	id := r.bundle.Identity()
	var at time.Time
	e = tx.QueryRow(r.ctx, `SELECT kaname.authority_protocol_enter_typed_v3(
  'accounts',ARRAY[$1::text],jsonb_build_array(jsonb_build_object('kind','account','id',$1::text)),
  'resource',$2,$3,$4,'participant')`, account, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&at)
	require.NoError(t, e)
	tag, e := tx.Exec(r.ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
 WHERE account_id=$1 AND revision=$3 AND suspended<>$2`, account, suspend, revision)
	require.NoError(t, e)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
}
