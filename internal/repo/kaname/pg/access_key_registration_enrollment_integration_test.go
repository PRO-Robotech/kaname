// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	accesskeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

const enrollAccessKeyRegistration = `SELECT kaname.authority_access_key_registration_install_v1($1::regrole,$2::regrole,$3,$4,$5,0,'')`

func TestAccessKeyRegistrationSignedEnrollmentProfiles(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	ceremony, missingSubject, wrongSubject := seedAccessKeyRegistrationCeremonies(t, r)
	call := declarerCtx(r.ctx, ceremony.user)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	seatRepo := kanamepg.New(seat, nil)
	identity := r.bundle.Identity()

	active, err := r.repo.AccessKeyRegistrationAdmissionActive(r.ctx)
	require.NoError(t, err)
	require.False(t, active)
	_, err = kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, seatRepo, r.bundle)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)

	args := []any{r.role, seatName, identity.ModelID, identity.CatalogID, identity.ProjectorVersion}
	_, err = r.runtime.Exec(r.ctx, enrollAccessKeyRegistration, args...)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, enrollAccessKeyRegistration, args...)
	require.NoError(t, err)
	active, err = r.repo.AccessKeyRegistrationAdmissionActive(r.ctx)
	require.NoError(t, err)
	require.True(t, active)

	// Neither login can complete a registration without the per-transaction
	// receipt. No challenge, authenticator, or registration payload is needed.
	const finish = `SELECT FROM kaname.authority_access_key_registration_execute_v1(clock_timestamp())`
	_, err = r.runtime.Exec(r.ctx, finish)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seat.Exec(r.ctx, finish)
	requireAccessDefinitionSQLState(t, err, "42501")

	checkGrantRefusals := func(t *testing.T, ctx context.Context, h *accesskeys.Handler) {
		t.Run("missing-self-subject", func(t *testing.T) {
			missingSubject.checkGrantRefusal(t, ctx, h, []string{})
		})
		t.Run("different-user-subject", func(t *testing.T) {
			wrongSubject.checkGrantRefusal(t, ctx, h, []string{"user:" + ceremony.user})
		})
	}
	t.Run("prepared", func(t *testing.T) {
		writer, err := kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, seatRepo, r.bundle)
		require.NoError(t, err)
		handler := ceremony.handler(t, writer)
		challenge, request := ceremony.response(t, call, handler)
		ceremony.checkCompletion(t, call, handler, challenge, request)
		t.Run("freshness-revoked-during-lock-wait", func(t *testing.T) {
			ceremony.checkFreshnessWait(t, call, handler, seatName)
		})
		checkGrantRefusals(t, call, handler)
	})
	t.Run("pair-refresh-and-transfer", checkAccessKeyRegistrationPairLifecycle)
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		writer, err := kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, seatRepo, r.bundle)
		require.NoError(t, err)
		handler := ceremony.handler(t, writer)
		challenge, request := ceremony.response(t, call, handler)
		ceremony.checkCompletion(t, call, handler, challenge, request)
		checkGrantRefusals(t, call, handler)
	})
	t.Run("static-full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		roles := groupCreationRoleWriters(t, r, full, seat)
		writer, err := kanamepg.NewEnrolledAccessKeyRegistrationWriter(r.ctx, roles, 0, "")
		require.NoError(t, err)
		scopedCall := contract.Context(call)
		handler := ceremony.handler(t, writer)
		challenge, request := ceremony.response(t, scopedCall, handler)
		ceremony.checkCompletion(t, scopedCall, handler, challenge, request)
		checkGrantRefusals(t, scopedCall, handler)
	})
	t.Run("published-full", func(t *testing.T) {
		published, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		snapshot, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
		require.NoError(t, err)
		pinned, err := authzsnapshot.WithContext(call, &snapshot)
		require.NoError(t, err)
		runtimeContract, err := kanamepg.NewPublishedFullWriterContract(pinned, r.repo, published)
		require.NoError(t, err)
		seatContract, err := kanamepg.NewPublishedFullWriterContract(pinned, seatRepo, published)
		require.NoError(t, err)
		runtime, err := r.repo.WithFullWriterContract(runtimeContract)
		require.NoError(t, err)
		executor, err := seatRepo.WithFullWriterContract(seatContract)
		require.NoError(t, err)
		roles, err := kanamepg.NewRolePolicyWriters(pinned, runtime, executor, r.bundle)
		require.NoError(t, err)
		_, err = kanamepg.NewEnrolledAccessKeyRegistrationWriter(pinned, roles, 0, "")
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		writer, err := kanamepg.NewEnrolledAccessKeyRegistrationWriter(pinned, roles, published.Revision, published.Digest)
		require.NoError(t, err)
		handler := ceremony.handler(t, writer)
		challenge, request := ceremony.response(t, pinned, handler)
		ceremony.checkCompletion(t, pinned, handler, challenge, request)
		checkGrantRefusals(t, pinned, handler)
	})
}

// Rotation changes the finite LOGIN pair and closes the test pools at cleanup.
// Its database and pools are local to this subtest so later profile transitions
// continue with the original enrollment regardless of this test's outcome.
func checkAccessKeyRegistrationPairLifecycle(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	original, originalName, _ := roleActorFiniteLogin(t, r)
	originalRepo := kanamepg.New(original, nil)
	id := r.bundle.Identity()
	install := func(name string) {
		t.Helper()
		_, err := r.admin.Exec(r.ctx, enrollAccessKeyRegistration, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion)
		require.NoError(t, err)
	}
	install(originalName)
	_, err := kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, originalRepo, r.bundle)
	require.NoError(t, err)

	const configure = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`
	_, err = r.admin.Exec(r.ctx, configure, r.role, originalName)
	require.NoError(t, err)
	// Refreshing the same finite LOGIN pair preserves its enrolled writer.
	// The physical guards still require a per-transaction receipt.
	active, err := r.repo.AccessKeyRegistrationAdmissionActive(r.ctx)
	require.NoError(t, err)
	require.True(t, active)
	writer, err := kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, originalRepo, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, writer)
	const finish = `SELECT FROM kaname.authority_access_key_registration_execute_v1(clock_timestamp())`
	_, err = original.Exec(r.ctx, finish)
	requireAccessDefinitionSQLState(t, err, "42501")
	install(originalName)
	_, err = kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, originalRepo, r.bundle)
	require.NoError(t, err)

	replacement, replacementName, _ := roleActorFiniteLogin(t, r)
	replacementRepo := kanamepg.New(replacement, nil)
	writer, err = kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, replacementRepo, r.bundle)
	require.Nil(t, writer)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	install(replacementName)
	_, err = kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, replacementRepo, r.bundle)
	require.NoError(t, err)

	// The retired LOGIN loses schema usage during finite role reconfiguration.
	// PostgreSQL refuses its earlier runtime-profile check before route readiness.
	writer, err = kanamepg.NewStagedAccessKeyRegistrationWriter(r.ctx, r.repo, originalRepo, r.bundle)
	require.Nil(t, writer)
	requireAccessDefinitionSQLState(t, err, "42501")
}
