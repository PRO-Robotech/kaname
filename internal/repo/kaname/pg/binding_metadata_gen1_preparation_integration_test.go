// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingGen1MetadataEnrolledReadOnlyPreparation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	focal := stageBinding(t, r, r.a, false)
	actor := bindingPublicOwner(t, r)
	pool, login, _ := roleActorFiniteLogin(t, r)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	const sig = "kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text)"
	var canEnter, ordinaryCanEnter, generalEntry, rawLabels bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1,$3,'EXECUTE'),has_function_privilege($2,$3,'EXECUTE'),
  has_function_privilege($1,'kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)','EXECUTE'),
  has_column_privilege($1,'kaname.access_bindings','labels','UPDATE')`, login, r.role, sig).Scan(&canEnter, &ordinaryCanEnter, &generalEntry, &rawLabels))
	require.True(t, canEnter)
	require.False(t, ordinaryCanEnter)
	require.False(t, generalEntry)
	require.False(t, rawLabels)
	type source struct{ physical, population, epochs json.RawMessage }
	capture := func() source {
		t.Helper()
		var s source
		require.NoError(t, pool.QueryRow(r.ctx, `SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b)),
   jsonb_build_object('generation',p.generation,'count',p.row_count,'revision',p.revision_sum),
   kaname.authority_policy_epoch_read(ARRAY['*'])
   FROM ONLY kaname.access_bindings b CROSS JOIN kaname.authority_policy_population_read(100000) p WHERE b.id=$1`, string(focal)).Scan(&s.physical, &s.population, &s.epochs))
		return s
	}
	enter := func(tx pgx.Tx, s source) (time.Time, error) {
		t.Helper()
		var at time.Time
		id := r.bundle.Identity()
		e := tx.QueryRow(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_prepare_v1(jsonb_build_object('type','user','id',$1::text),
   $2,$3,'{"labels":{"mark":"next"},"deletion_protection":true}'::jsonb,$4,$5,$6,$7,$8::text::regrole::oid,$8::text)`, actor, string(focal), s.physical, id.ModelID, id.CatalogID, id.ProjectorVersion, s.population, r.role).Scan(&at)
		return at, e
	}
	refusal := func(err error, code string) {
		t.Helper()
		var pe *pgconn.PgError
		require.ErrorAs(t, err, &pe)
		require.Equal(t, code, pe.Code, pe.Message)
	}
	// Configuring the LOGIN alone cannot authorize the uninitialized installation.
	s := capture()
	tx, err = pool.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = enter(tx, s)
	require.Error(t, err)
	require.NoError(t, tx.Rollback(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	s = capture()
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			s = capture()
		}
		t.Run(phase, func(t *testing.T) {
			tx, err := pool.Begin(r.ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(r.ctx) }()
			initial, err := enter(tx, s)
			require.NoError(t, err)
			var final time.Time
			require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2($1,ARRAY[]::text[],$2,100000)`, s.epochs, s.population).Scan(&final))
			require.True(t, final.After(initial))
			// Roles are writable by the role writer in its own program. An entered
			// binding read cannot exercise that permission, even with no affected rows.
			_, err = tx.Exec(r.ctx, `UPDATE kaname.roles SET description=description WHERE false`)
			refusal(err, "42501")
			var pe *pgconn.PgError
			require.ErrorAs(t, err, &pe)
			require.Contains(t, pe.Message, "authorization-only")
			require.NoError(t, tx.Rollback(r.ctx))
		})
	}
	// A previously equivalent JSON value at a different physical version is stale.
	changed := s
	changed.physical = json.RawMessage(`["0","(0,0)",{}]`)
	tx, err = pool.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = enter(tx, changed)
	refusal(err, "40001")
	require.NoError(t, tx.Rollback(r.ctx))
	require.JSONEq(t, string(s.physical), string(capture().physical))
}

func TestBindingGen1MetadataEnrolledGrantDecision(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	accountOwner := bindingPublicOwner(t, r)
	admin := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-meta-cluster-admin")
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-meta-recipient")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{admin, accountOwner, recipient})
	require.NoError(t, err)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, _, err = kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
	require.NoError(t, err)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(admin)))
	require.NoError(t, tx.Commit(r.ctx))
	focal := stageBinding(t, r, r.a, false)
	seedBindingUpdateMethod(t, r, accountOwner, focal)
	seedBindingUpdateMethod(t, r, admin, focal)
	scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, recipient, "gen1_meta_cluster_read",
		domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"share": "yes"}})
	pool, _, _ := roleActorFiniteLogin(t, r)
	tx, err = r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	writer, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
	require.NoError(t, err)
	state := func() string {
		t.Helper()
		var s string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
    (SELECT to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE id=$1),
    (SELECT count(*) FROM ONLY kaname.resource_journal),(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox),
    (SELECT count(*) FROM ONLY kaname.fga_outbox),(SELECT count(*) FROM ONLY kaname.subject_change_outbox))::text`, string(focal)).Scan(&s))
		return s
	}
	set := func(actor string, labels domain.Labels, dp bool) (domain.AccessBinding, bool, error) {
		r = bindingFunctionalRequestRig(t, r, base)
		return writer.UpdateBindingMetadata(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
			kaname.BindingMetadataDecision{ID: focal, ApplyDeletionProtection: true, DeletionProtection: dp, ApplyLabels: true, Labels: labels})
	}
	for _, phase := range []string{"prepared", "active"} {
		r = bindingFunctionalRequestRig(t, r, base)
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		before := state()
		require.NoError(t, writer.CheckBindingMetadataScope(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(accountOwner)}, focal))
		err = writer.CheckBindingMetadataScope(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}, focal)
		require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
		require.Equal(t, before, state())
		_, _, err = set(accountOwner, domain.Labels{"share": "yes"}, true)
		require.Error(t, err)
		require.True(t, errors.Is(err, iamerr.ErrPermissionDenied) || errors.Is(err, kaname.ErrCapturedProducerInsufficient), "%v", err)
		require.Equal(t, before, state())
		updated, changed, err := set(admin, domain.Labels{"share": "yes"}, true)
		require.NoError(t, err)
		require.True(t, changed)
		require.True(t, updated.DeletionProtection)
		require.Equal(t, domain.Labels{"share": "yes"}, updated.Labels)
		before = state()
		_, changed, err = set(admin, domain.Labels{"share": "yes"}, true)
		require.NoError(t, err)
		require.False(t, changed)
		require.Equal(t, before, state())
		updated, changed, err = set(accountOwner, domain.Labels{}, false)
		require.NoError(t, err)
		require.True(t, changed)
		require.False(t, updated.DeletionProtection)
		require.Empty(t, updated.Labels)
	}
}
