// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestInitialClusterAccessLabelApplyGen1ExactAndRevocable(t *testing.T) {
	testInitialClusterAccessLabelApplyExactAndRevocable(t, false, false)
}

func TestInitialClusterAccessLabelApplyFULLExactAndRevocable(t *testing.T) {
	t.Run("canonical", func(t *testing.T) {
		testInitialClusterAccessLabelApplyExactAndRevocable(t, true, false)
	})
	t.Run("published", func(t *testing.T) {
		testInitialClusterAccessLabelApplyExactAndRevocable(t, true, true)
	})
}

func testInitialClusterAccessLabelApplyExactAndRevocable(t *testing.T, full, published bool) {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t)
	chosen := seedMemberUser(t, r.ctx, r.admin, r.a, "cluster-apply-chosen")
	other := seedMemberUser(t, r.ctx, r.admin, r.b, "cluster-apply-other")
	unverified := seedMemberUser(t, r.ctx, r.admin, r.a, "cluster-apply-unverified")
	blocked := seedMemberUser(t, r.ctx, r.admin, r.a, "cluster-apply-blocked")
	revoker := bindingPublicOwner(t, r)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{chosen, other, blocked, revoker})
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=$1`, blocked)
	require.NoError(t, err)
	// A separate existing authority verifies the normal Revoke/Delete paths.
	// Neither selected recipient has this cluster administrative grant.
	require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
		if _, _, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx,
			domain.GrantSubjectTypeUser, domain.SubjectID(revoker), revoker); err != nil {
			return err
		}
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(revoker))
	}))

	declare := func(account, resource, key string, values ...string) kanamepg.AccessLabelDeclarationResult {
		t.Helper()
		out, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Cluster: account == "", Account: account, Module: "iam", Resource: resource, Key: key, Values: values,
		})
		require.NoError(t, err)
		return out
	}
	stale := declare("", "account", "classification", "internal")
	exact := declare("", "account", "classification", "public")
	foreignScope := declare(r.a, "account", "tenant-classification", "internal")
	foreignResource := declare("", "project", "project-classification", "internal")
	neighbor := declare("", "account", "classification-neighbor", "internal")
	in := kanamepg.InitialClusterAccessLabelApply{
		Recipient: domain.UserID(chosen), DefinitionID: domain.AccessLabelDefinitionID(exact.ID), ExpectedRevision: exact.Revision,
	}
	type counts struct{ roles, bindings, projections, receipts, grants, admins int }
	state := func() counts {
		t.Helper()
		var out counts
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.roles), (SELECT count(*) FROM ONLY kaname.access_bindings),
 (SELECT count(*) FROM ONLY kaname.authority_role_access_label_rule),
 (SELECT count(*) FROM ONLY kaname.authority_initial_cluster_apply_issuance),
 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.access_binding.granted'),
 (SELECT count(*) FROM ONLY kaname.cluster_admin_grants)`).
			Scan(&out.roles, &out.bindings, &out.projections, &out.receipts, &out.grants, &out.admins))
		return out
	}
	baseline := state()
	issue := func(ctx context.Context, repo *kanamepg.Repository, in kanamepg.InitialClusterAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error) {
		return repo.IssueInitialStagedClusterAccessLabelApply(ctx, in, r.bundle)
	}
	var fullContract *kanamepg.FullWriterContract
	if full {
		r.repo, fullContract = fullContractActivate(t, r)
		_, err = owner.IssueInitialStagedClusterAccessLabelApply(r.ctx, in, r.bundle)
		require.Error(t, err, "Gen1 entry must reject an active FULL contract")
		issue = func(ctx context.Context, repo *kanamepg.Repository, in kanamepg.InitialClusterAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error) {
			return repo.IssueInitialClusterAccessLabelApply(ctx, in, r.bundle)
		}
	} else {
		require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
		_, err = owner.IssueInitialClusterAccessLabelApply(r.ctx, in, r.bundle)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	}
	var publishedSnapshot *authzsnapshot.Snapshot
	if published {
		first, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		require.Equal(t, int64(1), first.Revision)
		reader := kanamepg.NewCatalogRepo(r.runtime)
		publish := func(base kanamepg.PublicationAuthorityBundle, edition int) kanamepg.PublicationAuthorityBundle {
			t.Helper()
			snapshot, err := reader.LoadActivePublication(r.ctx)
			require.NoError(t, err)
			require.Equal(t, base.Revision, snapshot.Revision)
			pinned, err := authzsnapshot.WithContext(declarerCtx(r.ctx, revoker), &snapshot)
			require.NoError(t, err)
			contract, err := kanamepg.NewPublishedFullWriterContract(pinned, r.repo, base)
			require.NoError(t, err)
			writer, err := kanamepg.NewCatalogWriteRepo(r.runtime).WithFullWriterContract(contract)
			require.NoError(t, err)
			document := []byte(fmt.Sprintf(`apiVersion: iam/v1
module: erp
revision: %d
resources:
  - name: contract
    objectType: erp_contract
    parents: [project]
    producer: authored
    verbs: [get]
`, edition))
			plan, err := modulecatalog.PlanCatalogPublication(pinned, writer, "erp", document, 8192)
			require.NoError(t, err)
			published, err := modulecatalog.ApplyCatalogPublication(pinned, writer, "erp", document, 8192, plan.StateToken)
			require.NoError(t, err)
			require.Equal(t, base.Revision+1, published.Revision)
			pending, err := owner.LoadPublicationAuthorityBundle(r.ctx)
			require.NoError(t, err)
			require.Equal(t, published.Revision, pending.Revision)
			require.Equal(t, published.Digest, pending.Digest)
			require.Equal(t, published.CatalogID, pending.CatalogID)
			return pending
		}
		activate := func(pending kanamepg.PublicationAuthorityBundle) kanamepg.PublicationAuthorityBundle {
			t.Helper()
			advanced, err := owner.AdvanceNextCatalogPublication(r.ctx, pending)
			require.NoError(t, err)
			require.True(t, advanced)
			active, err := owner.LoadPublicationAuthorityBundle(r.ctx)
			require.NoError(t, err)
			require.Equal(t, pending.Revision, active.Revision)
			return active
		}
		second := activate(publish(first, 1))
		third := publish(second, 2)
		require.Equal(t, int64(3), third.Revision)
		require.Equal(t, second.Digest, third.Digest)
		require.Equal(t, second.CatalogID, third.CatalogID)
		_, err = owner.IssueInitialPublishedClusterAccessLabelApply(r.ctx, in, third)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		publication := activate(third)
		_, err = owner.IssueInitialPublishedClusterAccessLabelApply(r.ctx, in, second)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		_, err = owner.IssueInitialClusterAccessLabelApply(r.ctx, in, publication.Bundle)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		snapshot, err := reader.LoadActivePublication(r.ctx)
		require.NoError(t, err)
		require.Equal(t, publication.Revision, snapshot.Revision)
		publishedSnapshot = &snapshot
		fullContract, err = kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, publication)
		require.NoError(t, err)
		r.repo, err = r.repo.WithFullWriterContract(fullContract)
		require.NoError(t, err)
		r.bundle = publication.Bundle
		issue = func(ctx context.Context, repo *kanamepg.Repository, in kanamepg.InitialClusterAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error) {
			return repo.IssueInitialPublishedClusterAccessLabelApply(ctx, in, publication)
		}
	}
	_, err = issue(r.ctx, r.repo, in)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname._authority_initial_cluster_apply_project_v1($1::uuid,$2,$3,$4)`,
		in.DefinitionID, in.ExpectedRevision, in.Recipient, ids.NewID(domain.PrefixRole))
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, `SELECT kaname._authority_initial_cluster_apply_target_v1($1::uuid,$2,$3)`,
		in.DefinitionID, in.ExpectedRevision, in.Recipient)
	requireAccessDefinitionSQLState(t, err, "42501")

	for _, tc := range []struct {
		name       string
		recipient  string
		definition kanamepg.AccessLabelDeclarationResult
	}{
		{"unknown-user", ids.NewID(domain.PrefixUser), exact},
		{"unverified-user", unverified, exact},
		{"blocked-verified-user", blocked, exact},
		{"unknown-uuid", chosen, kanamepg.AccessLabelDeclarationResult{ID: "07de0330-205d-449b-9c83-d82404e8f123", Revision: 1}},
		{"stale-revision", chosen, stale},
		{"wrong-scope", chosen, foreignScope},
		{"wrong-resource", chosen, foreignResource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := issue(r.ctx, owner, kanamepg.InitialClusterAccessLabelApply{
				Recipient: domain.UserID(tc.recipient), DefinitionID: domain.AccessLabelDefinitionID(tc.definition.ID), ExpectedRevision: tc.definition.Revision,
			})
			requireAccessDefinitionSQLState(t, err, "42501")
		})
	}
	require.Equal(t, baseline, state())

	type result struct {
		issued kanamepg.InitialAccessLabelApplyResult
		err    error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			issued, err := issue(r.ctx, owner, in)
			results <- result{issued, err}
		}()
	}
	first, second := <-results, <-results
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	require.Equal(t, first.issued, second.issued)
	issued := first.issued
	require.Equal(t, counts{baseline.roles + 1, baseline.bindings + 1, baseline.projections + 1, baseline.receipts + 1, baseline.grants + 1, baseline.admins}, state())

	twin := in
	twin.Recipient = domain.UserID(other)
	_, err = issue(r.ctx, owner, twin)
	require.ErrorContains(t, err, "первая выдача уже записана")

	binding := bindingRow(t, r, issued.BindingID)
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(chosen)}
	require.Equal(t, []domain.Subject{recipient}, binding.Subjects)
	require.Equal(t, domain.ScopeCluster, binding.Scope)
	require.Equal(t, domain.ClusterSingletonID, binding.ResourceID)
	require.Equal(t, domain.AccessBindingStatusActive, binding.Status)
	require.Equal(t, domain.AccessTarget{AllInScope: true}, binding.Target)
	require.False(t, binding.System)
	require.False(t, binding.DeletionProtection)

	var valid bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS (
 SELECT FROM ONLY kaname.authority_initial_cluster_apply_issuance i
 JOIN ONLY kaname.authority_role_access_label_rule p ON (p.role_id,p.definition_id)=(i.role_id,i.definition_id)
 JOIN ONLY kaname.access_bindings b ON (b.id,b.role_id)=(i.binding_id,i.role_id)
 JOIN ONLY kaname.access_binding_subjects s ON (s.binding_id,s.subject_type,s.subject_id)=(b.id,'user',i.recipient_user_id)
 WHERE i.definition_id=$1::uuid AND i.definition_revision=$2 AND i.recipient_user_id=$3 AND i.role_id=$4 AND i.binding_id=$5
   AND b.grant_capability_version=1 AND p.xmin=i.xmin AND b.xmin=i.xmin AND s.xmin=i.xmin
   AND (s.resource_type,s.resource_id)=('cluster','cluster_root'))`, in.DefinitionID, in.ExpectedRevision, chosen, issued.RoleID, issued.BindingID).Scan(&valid))
	require.True(t, valid)
	rd, err := r.repo.Reader(r.ctx)
	require.NoError(t, err)
	role, err := rd.Roles().Get(r.ctx, issued.RoleID)
	require.NoError(t, rd.Rollback(r.ctx))
	require.NoError(t, err)
	require.True(t, role.IsSystem)
	require.Empty(t, role.Permissions)
	require.Empty(t, role.OwnerModule)
	anchor := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	compiled := r.bundle.Compile(granteffect.Binding{
		SourceID: string(issued.BindingID), Role: role, Scope: anchor, Target: binding.Target,
		Recipient: recipient, Subjects: binding.Subjects, CapabilityVersion: 1,
	})
	require.True(t, compiled.Complete(), "%v", compiled.Obligations())
	effects := compiled.Effects()
	require.Len(t, effects, 1)
	require.Equal(t, granteffect.ApplyAccessLabel, effects[0].Kind)
	require.Equal(t, anchor, effects[0].Anchor)
	require.Equal(t, in.DefinitionID, effects[0].DefinitionID)
	require.NotEqual(t, domain.AccessLabelDefinitionID(neighbor.ID), effects[0].DefinitionID)

	withdrawal := withdrawalParticipant(t, r, nil)
	if !full {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	}
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	relations := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	ops := operations.NewRepo(r.runtime, "kaname")
	ctx := declarerCtx(r.ctx, revoker)
	if publishedSnapshot != nil {
		ctx, err = authzsnapshot.WithContext(ctx, publishedSnapshot)
		require.NoError(t, err)
	}
	if fullContract != nil {
		ctx = fullContract.Context(ctx)
	}
	revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).WithBindingWithdrawal(withdrawal).WithRelationStore(relations, slog.Default())
	op, err := revoke.Execute(ctx, issued.BindingID)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, ctx, ops, op.ID).Error)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, issued.BindingID).Status)
	repeated, err := issue(r.ctx, owner, in)
	require.NoError(t, err)
	require.Equal(t, issued, repeated)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, issued.BindingID).Status)

	remove := bindingapp.NewDeleteAccessBindingUseCase(r.repo, ops).WithBindingWithdrawal(withdrawal).WithRelationStore(relations, slog.Default())
	op, err = remove.Execute(ctx, issued.BindingID)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, ctx, ops, op.ID).Error)
	repeated, err = issue(r.ctx, owner, in)
	require.NoError(t, err)
	require.Equal(t, issued, repeated)
	require.Equal(t, counts{baseline.roles + 1, baseline.bindings, baseline.projections + 1, baseline.receipts + 1, baseline.grants + 1, baseline.admins}, state())
}
