// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type fullInitializationFence struct{ commitErr error }

func (fullInitializationFence) FullInitialization() bool                     { return true }
func (fullInitializationFence) Check(context.Context, pgx.Tx) error          { return nil }
func (f fullInitializationFence) BeforeCommit(context.Context, pgx.Tx) error { return f.commitErr }

func TestManagedFullAuthorityTransitions(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	seat, name, _ := roleActorFiniteLogin(t, r)
	executor := kanamepg.New(seat, nil)
	ctx := initializationtx.WithFence(r.ctx, fullInitializationFence{})
	lost := errors.New("test initializer lost before commit")
	interrupted := initializationtx.WithFence(r.ctx, fullInitializationFence{commitErr: lost})
	check := func(required, staged int, phase string) {
		t.Helper()
		var actualRequired, actualStaged int
		var actualPhase string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT required_contract, staged_contract, phase
			FROM ONLY kaname.authority_writer_contract c
			JOIN ONLY kaname.authority_semantic_identity i USING (singleton) WHERE c.singleton`).
			Scan(&actualRequired, &actualStaged, &actualPhase))
		require.Equal(t, required, actualRequired)
		require.Equal(t, staged, actualStaged)
		require.Equal(t, phase, actualPhase)
	}
	require.ErrorIs(t, owner.StageFullAuthorityBundle(ctx, r.bundle), kaname.ErrSemanticIdentityUnavailable)
	created, err := owner.BootstrapMetadataAuthority(ctx, r.bundle, r.role)
	require.NoError(t, err)
	require.True(t, created)
	created, err = owner.BootstrapMetadataAuthority(ctx, r.bundle, r.role)
	require.NoError(t, err)
	require.False(t, created)
	rows, err := kanamepg.NewCatalogRepo(r.admin).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	other, err := granteffect.NewBundle(ctx, r.bundle.ModelSource()+"\ntype initialization_child\n  relations\n    define parent: [account]\n", rows, granteffect.ProjectorVersion)
	require.NoError(t, err)
	require.NotEqual(t, r.bundle.ModelSource(), other.ModelSource())
	require.ErrorIs(t, owner.StageFullAuthorityBundle(ctx, other), kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, owner.ActivateFullAuthorityBundle(ctx, r.bundle), kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, owner.StageFullAuthorityBundle(interrupted, r.bundle), lost)
	check(1, 1, "prepared")
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, r.bundle))
	require.ErrorIs(t, owner.StageFullAuthorityBundle(ctx, r.bundle), kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, owner.ActivateFullAuthorityBundle(ctx, other), kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, owner.ActivateFullAuthorityBundle(interrupted, r.bundle), lost)
	check(1, 2, "prepared")
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, r.bundle))
	check(2, 2, "active")
	require.NoError(t, owner.ValidateFullAuthorityBundle(ctx, r.bundle))
	require.ErrorIs(t, owner.StageFullAuthorityBundle(ctx, r.bundle), kaname.ErrSemanticIdentityUnavailable)
	enrollment := kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: name, Full: true}
	require.ErrorIs(t, owner.EnrollFullUserUnblock(interrupted, executor, enrollment), lost)
	require.NoError(t, owner.EnrollFullUserUnblock(ctx, executor, enrollment))
}

func TestManagedFullAuthorityKeepsActiveGen1(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	_, err := owner.BootstrapMetadataAuthority(r.ctx, r.bundle, r.role)
	require.NoError(t, err)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	ctx := initializationtx.WithFence(r.ctx, fullInitializationFence{})
	_, err = owner.BootstrapMetadataAuthority(ctx, r.bundle, r.role)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, owner.StageFullAuthorityBundle(ctx, r.bundle), kaname.ErrSemanticIdentityUnavailable)
	lifecycleState(t, r, "active", "strict")
	_, err = owner.BootstrapMetadataAuthority(r.ctx, r.bundle, r.role)
	require.NoError(t, err)
}
