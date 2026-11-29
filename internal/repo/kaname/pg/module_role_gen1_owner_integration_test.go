// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/authorityprotocol"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestGen1OwnerModuleRoleInstallationKeepsRuntimeGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	ctx := r.ctx
	const module, roleName = "ridfirst", "ridfirst.reader"
	const description = "Independent module reader fixture"
	roleID := domain.SystemRoleID(roleName)
	fixture := installruntime.NewRIDDeliveryFixture()
	document := bytes.Replace(fixture.First, []byte("module: ridfirst\n"), []byte("module: ridfirst\nrevision: 1\n"), 1)
	m, err := manifest.Load(document)
	require.NoError(t, err)
	require.Equal(t, module, m.Module)
	revision, versioned := m.Revision()
	require.True(t, versioned)
	_, err = modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(r.admin)).Apply(ctx, m)
	require.NoError(t, err)
	bundle := catalogAtomicBundle(t, r, m)
	edition := kaname.AuthorityModuleEdition{Module: module, Revision: revision, Digest: m.Digest()}
	require.NoError(t, owner.StageAuthorityBundle(ctx, bundle, edition))
	seatPool, _, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	for _, install := range []string{
		`SELECT kaname.authority_binding_gen1_metadata_install_v1()`,
		`SELECT kaname.authority_role_gen1_install_v1()`,
	} {
		tx, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, err = tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, install)
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
	}
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, bundle, edition))
	bindingWriter, err := kanamepg.NewEnrolledBindingMetadataWriter(ctx, r.repo, seat, bundle)
	require.NoError(t, err)
	_, err = kanamepg.NewEnrolledRoleMutationWriter(ctx, bindingWriter)
	require.NoError(t, err)

	live, err := kanamepg.NewCatalogRepo(r.runtime).ReadLiveCatalog(ctx)
	require.NoError(t, err)
	registry, err := seed.LoadPermissionRegistry(ctx, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	rights, _, _, err := moduleroles.BuildCatalogRightsExport(live, registry)
	require.NoError(t, err)

	// Ordinary runtime has the startup role entry. Its actual INSERT still hits the marked guard.
	requireGuard := func(err error) {
		t.Helper()
		var blocked *pgconn.PgError
		require.ErrorAs(t, err, &blocked)
		require.Equal(t, "42501", blocked.Code)
		require.Equal(t, "role_gen1_enrolled_command", blocked.ConstraintName)
	}
	raw, err := authorityprotocol.OpenParticipant(ctx, r.runtime, kaname.AuthorityRole)
	require.NoError(t, err)
	lifecycleRollback(t, raw)
	_, err = raw.Exec(ctx, `INSERT INTO kaname.roles(id,cluster_id,owner_module,name,description,permissions,rules,created_at,updated_at)
VALUES($1,'cluster_root',$2,$3,'raw','[]',
 '[{"module":"ridfirst","resources":["objects"],"verbs":["get","list"]}]',now(),now())`, roleID, module, roleName)
	requireGuard(err)
	require.NoError(t, raw.Rollback(ctx))
	err = r.repo.ValidateModuleRolesGen1Owner(ctx)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.ErrorContains(t, err, "LOGIN владельца миграций")
	_, err = r.repo.ApplyModuleRolesGen1(ctx, bundle, m, kanamepg.ModuleSeedDelivered, rights)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Zero(t, countRoleRows(t, ctx, r.admin, roleID))

	first, err := owner.ApplyModuleRolesGen1(ctx, bundle, m, kanamepg.ModuleSeedDelivered, rights)
	require.NoError(t, err)
	require.Equal(t, module, first.Census.Module)
	require.Equal(t, 1, first.Census.Declared)
	require.Equal(t, 1, first.Census.OfThisModule)
	require.Equal(t, first.Census.LiveExamined, first.Census.OfThisModule+first.Census.OtherModule+first.Census.WithoutOwner)
	require.Equal(t, moduleroles.Report{Module: module, SectionDeclared: true, Declared: 1, Written: 1,
		Names: []string{roleName}, Census: first.Census}, first)
	var storedDescription string
	var refs, verbs []string
	var selectors int
	var pending bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT r.description,
 ARRAY(SELECT module||'.'||resource||'.'||coalesce(verb,'') FROM ONLY kaname.role_rule_ref WHERE role_id=$1 ORDER BY 1),
 ARRAY(SELECT object_type||'.'||verb FROM ONLY kaname.role_verb WHERE role_id=$1 ORDER BY 1),
 (SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1 AND arm='anchor'
  AND object_types=ARRAY['ridfirst.objects'] AND verbs_by_type='{"ridfirst.objects":["get","list"]}'::jsonb),
 EXISTS(SELECT FROM ONLY kaname.role_selector_verbs_pending WHERE role_id=$1)
FROM ONLY kaname.roles r WHERE r.id=$1 AND r.name=$2 AND r.owner_module=$3 AND r.cluster_id='cluster_root' AND r.is_system AND r.live`,
		roleID, roleName, module).Scan(&storedDescription, &refs, &verbs, &selectors, &pending))
	require.Equal(t, description, storedDescription)
	require.Equal(t, []string{"ridfirst.objects.get", "ridfirst.objects.list"}, refs)
	require.Equal(t, []string{"ridfirst.objects.get", "ridfirst.objects.list"}, verbs)
	require.Equal(t, 1, selectors)
	require.False(t, pending)

	snapshot := func() string {
		t.Helper()
		var rows string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_build_array(r.xmin::text,to_jsonb(r)) FROM ONLY kaname.roles r WHERE r.id=$1),
 (SELECT jsonb_agg(jsonb_build_array(x.xmin::text,to_jsonb(x)) ORDER BY to_jsonb(x)::text) FROM ONLY kaname.role_rule_ref x WHERE x.role_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(x.xmin::text,to_jsonb(x)) ORDER BY to_jsonb(x)::text) FROM ONLY kaname.role_rule_selectors x WHERE x.role_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(x.xmin::text,to_jsonb(x)) ORDER BY to_jsonb(x)::text) FROM ONLY kaname.role_verb x WHERE x.role_id=$1))::text`,
			roleID).Scan(&rows))
		return rows
	}
	installed := snapshot()
	startup := moduleroles.NewApplier(moduleroles.WithModuleSeedRoleProjection(moduleroles.NewRepoTxRunner(r.repo), bundle, nil, []*manifest.Manifest{m}), rights)
	repeated, err := startup.Apply(ctx, m, moduleroles.BootActorID)
	require.NoError(t, err)
	require.Equal(t, moduleroles.Report{Module: module, SectionDeclared: true, Declared: 1,
		Unchanged: 1, Census: first.Census}, repeated)
	require.Equal(t, installed, snapshot(), "ordinary startup did not rewrite any installed role row")

	modified := bytes.Replace(document, []byte(description), []byte("Uninstalled module reader fixture"), 1)
	mismatch, err := manifest.Load(modified)
	require.NoError(t, err)
	otherRevision, versioned := mismatch.Revision()
	require.True(t, versioned)
	require.Equal(t, revision, otherRevision)
	require.NotEqual(t, m.Digest(), mismatch.Digest())
	_, err = owner.ApplyModuleRolesGen1(ctx, bundle, mismatch, kanamepg.ModuleSeedDelivered, rights)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Equal(t, installed, snapshot(), "a different manifest at the installed revision cannot modify the role")

	raw, err = authorityprotocol.OpenParticipant(ctx, r.runtime, kaname.AuthorityRole)
	require.NoError(t, err)
	lifecycleRollback(t, raw)
	_, err = raw.Exec(ctx, `UPDATE ONLY kaname.roles SET description='raw' WHERE id=$1`, roleID)
	requireGuard(err)
	require.NoError(t, raw.Rollback(ctx))
	require.Equal(t, installed, snapshot(), "the enrolled guard remains in force after owner installation")
}
