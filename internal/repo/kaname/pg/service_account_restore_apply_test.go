// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFullServiceAccountEnableRequiresExactHeldApplyAccessLabel(t *testing.T) {
	w, sourceBinding, exact := seedServiceAccountHeldApply(t)
	w.activate(t)
	r := w.r
	var sourceRole string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, sourceBinding).Scan(&sourceRole))
	_, err := r.runtime.Exec(r.ctx, `SELECT kaname.authority_sa_state_restore_apply_source_v1(
 $1,'user',$2,'account',$3,$4::uuid,clock_timestamp(),$5,'user',$2,repeat('a',64),$6,'1','(0,1)','1','(0,1)',17,10)`,
		w.sa.ID, w.actor, r.a, exact, sourceBinding, sourceRole)
	var rejected *pgconn.PgError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, "42501", rejected.Code)
	require.Contains(t, rejected.Message, "attestation required")
	requireServiceAccountHeldApply(t, w)
}

func TestGen1ServiceAccountEnableRequiresExactHeldApplyAccessLabel(t *testing.T) {
	w, _, _ := seedServiceAccountHeldApply(t)
	r := w.r
	w.full = r.repo
	checkPhase := func(t *testing.T, phase, enforcement string) {
		t.Helper()
		lifecycleState(t, r, phase, enforcement)
		var required, staged int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT required_contract,staged_contract FROM kaname.authority_writer_contract WHERE singleton`).Scan(&required, &staged))
		require.Equal(t, []int{1, 1}, []int{required, staged})

		t.Run("legacy", func(t *testing.T) {
			metadata, required, err := r.repo.LoadLegacyLabelAuthority(r.ctx, r.bundle.ModelSource())
			require.NoError(t, err)
			require.True(t, required)
			world := w
			world.factory, err = metadata.WithInstalledServiceAccountState(r.ctx)
			require.NoError(t, err)
			requireServiceAccountHeldApply(t, world)
		})
		t.Run("staged", func(t *testing.T) {
			bundle, err := r.repo.LoadAuthorityBundle(r.ctx, r.bundle.ModelSource())
			require.NoError(t, err)
			metadata, err := kanamepg.NewStagedMetadataMutationWriters(r.ctx, r.repo, bundle)
			require.NoError(t, err)
			world := w
			world.factory, err = metadata.WithInstalledServiceAccountState(r.ctx)
			require.NoError(t, err)
			requireServiceAccountHeldApply(t, world)
		})
	}
	t.Run("prepared", func(t *testing.T) { checkPhase(t, "prepared", "compatibility") })
	t.Run("active", func(t *testing.T) {
		require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
		checkPhase(t, "active", "strict")
	})
}

func seedServiceAccountHeldApply(t *testing.T) (saStateWorld, domain.AccessBindingID, string) {
	t.Helper()
	r := writerProtocolRig(t)
	owner := lifecycleOwner(r)
	sa := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "state-apply-target")
	actor := seedMemberUser(t, r.ctx, r.admin, r.a, "state-apply-issuer")
	other := seedMemberUser(t, r.ctx, r.admin, r.a, "state-apply-other")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{actor, other})
	require.NoError(t, err)
	declare := func(key string) string {
		definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: r.a, Module: "iam", Resource: "serviceAccount", Key: key, Values: []string{"allowed"},
		})
		require.NoError(t, err)
		return definition.ID
	}
	exact, unrelated := declare("state-apply-exact"), declare("state-apply-other")
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	target := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(sa.ID)}
	seedMetadataActualApplyForSubject(t, r, target, scope, "state_apply_target", nil, exact)
	sourceBinding := seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)}, scope, "state_apply_issuer", nil, exact)
	seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(other)}, scope, "state_apply_other", nil, unrelated)

	// Both operators have the same method permission and cluster authority.
	source := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	for _, editor := range []struct{ user, role string }{{actor, "state_apply_editor"}, {other, "state_apply_other_editor"}} {
		binding := groupLifecycleBinding(t, r, r.a, editor.user, editor.role, domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}})
		require.NoError(t, engine.ReconcileBinding(r.ctx, binding))
	}
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	cluster := kanamepg.NewClusterAdminGrantWriter(r.admin)
	grantor := bindingPublicOwner(t, r)
	var tuples []service.RelationTuple
	for _, user := range []string{actor, other} {
		_, created, err := cluster.Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(user), grantor)
		require.NoError(t, err)
		require.True(t, created)
		tuples = append(tuples, service.RelationTuple{
			User: domain.FGASubjectRef(string(domain.SubjectTypeUser), user), Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
		})
	}
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, tuples))
	require.NoError(t, tx.Commit(r.ctx))
	return saStateWorld{r: r, sa: sa, actor: actor, outsider: other, ops: operations.NewRepo(r.runtime, "kaname")}, sourceBinding, exact
}

func requireServiceAccountHeldApply(t *testing.T, w saStateWorld) {
	t.Helper()
	r := w.r
	set := func(actor string, enabled bool, want codes.Code) {
		t.Helper()
		op, err := w.execute(declarerCtx(r.ctx, actor), enabled)
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, w.ops, op.ID)
		if want == codes.OK {
			require.Nil(t, done.Error)
			return
		}
		require.NotNil(t, done.Error)
		require.EqualValues(t, want, done.Error.Code, done.Error.Message)
	}

	set(w.outsider, false, codes.OK)
	set(w.outsider, false, codes.OK)
	require.False(t, saStateEnabled(t, w))
	before := saStateSnapshot(t, w)

	set(w.outsider, true, codes.PermissionDenied)
	require.Equal(t, before, saStateSnapshot(t, w), "denial preserves the account, cutoff, audit, journal, and reconcile output")

	set(w.actor, true, codes.OK)
	require.True(t, saStateEnabled(t, w))
	set(w.outsider, true, codes.OK)
	require.True(t, saStateEnabled(t, w))
}
