// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessEnrollmentUsesTheRegisteredSeat(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	const ready = `SELECT kaname.membership_access_ready($1::oid,$2,$3,$4,$5,$6,$7)`
	r, owner := writerProtocolRigBeforePreparation(t)
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	target := kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName}
	identity := r.bundle.Identity()
	var runtimeOID uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT session_user::regrole::oid`).Scan(&runtimeOID))
	readyArgs := func(revision int64, digest string) []any {
		return []any{runtimeOID, r.role, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, revision, digest}
	}
	read := func(t *testing.T, pool *pgxpool.Pool, revision int64, digest string) bool {
		t.Helper()
		var available bool
		require.NoError(t, pool.QueryRow(r.ctx, ready, readyArgs(revision, digest)...).Scan(&available))
		return available
	}
	denied := func(t *testing.T, pool *pgxpool.Pool) {
		t.Helper()
		var available bool
		err := pool.QueryRow(r.ctx, ready, readyArgs(target.Revision, target.Digest)...).Scan(&available)
		requireAccessDefinitionSQLState(t, err, "42501")
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	denied(t, seatPool)
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, seat, target))
	require.True(t, read(t, seatPool, 0, ""))
	denied(t, r.runtime)
	require.False(t, read(t, r.admin, 0, ""), "owner LOGIN is not the enrolled seat")

	t.Run("finite privileges", func(t *testing.T) {
		for _, query := range []string{
			`SELECT FROM ONLY kaname.operations LIMIT 1`,
			`SELECT FROM ONLY kaname.operation_admissions LIMIT 1`,
			`SELECT FROM ONLY kaname_history.membership_changes LIMIT 1`,
			`SELECT kaname_history.membership_writer_ready()`,
		} {
			_, err := seatPool.Exec(r.ctx, query)
			requireAccessDefinitionSQLState(t, err, "42501")
		}
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		_, err = tx.Exec(r.ctx, `ALTER FUNCTION kaname.membership_access_read_pair(text,text,text,bigint,boolean)
			SET search_path=pg_catalog`)
		require.NoError(t, err)
		var intact bool
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname_history.membership_writer_ports_ready($1::oid,$2::regrole::oid,true)`,
			runtimeOID, seatName).Scan(&intact))
		require.False(t, intact)
	})

	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, kanamepg.VerifyMembershipAccessProfileForTest(r.ctx, r.repo, seat, r.bundle, 0, ""))
	require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
	primary, _ := fullContractActivate(t, r)
	target.Full = true
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, seat, target))
	seatContract, err := kanamepg.NewFullWriterContract(r.ctx, seat, r.bundle)
	require.NoError(t, err)
	staticSeat, err := seat.WithFullWriterContract(seatContract)
	require.NoError(t, err)
	require.NoError(t, kanamepg.VerifyMembershipAccessProfileForTest(r.ctx, primary, staticSeat, r.bundle, 0, ""))

	publication, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	require.False(t, read(t, seatPool, 0, ""))
	require.False(t, read(t, seatPool, publication.Revision, "stale"))
	target.Revision, target.Digest = publication.Revision, publication.Digest
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, seat, target))
	require.True(t, read(t, seatPool, target.Revision, target.Digest))
	publishedPrimary, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, publication)
	require.NoError(t, err)
	primary, err = r.repo.WithFullWriterContract(publishedPrimary)
	require.NoError(t, err)
	publishedSeat, err := kanamepg.NewPublishedFullWriterContract(r.ctx, seat, publication)
	require.NoError(t, err)
	verifiedSeat, err := seat.WithFullWriterContract(publishedSeat)
	require.NoError(t, err)
	require.NoError(t, kanamepg.VerifyMembershipAccessProfileForTest(r.ctx, primary, verifiedSeat, r.bundle, target.Revision, target.Digest))
	require.Error(t, kanamepg.VerifyMembershipAccessProfileForTest(r.ctx, primary, staticSeat, r.bundle, target.Revision, target.Digest))

	replacementPool, replacementName, _ := roleActorFiniteLogin(t, r)
	denied(t, seatPool)
	denied(t, replacementPool)
	require.Error(t, owner.EnrollMembershipAccess(r.ctx, seat, target))
	target.ExecutorRole = replacementName
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, kanamepg.New(replacementPool, nil), target))
	require.True(t, read(t, replacementPool, target.Revision, target.Digest))
	denied(t, seatPool)
}
