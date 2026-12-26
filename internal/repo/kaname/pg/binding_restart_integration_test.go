// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

// Replacing a pod calls all three startup lanes. Replaying an unchanged
// projection must preserve even a snapshot taken before any of those calls.
// The staging connection is paused outside the signed writer transaction.
func TestBindingStageSurvivesReplicaStartup(t *testing.T) {
	r := writerProtocolRig(t)
	stageSeedGroups(t, r, r.a, 2, "blue")
	id := stageBinding(t, r, r.a, false)
	role := declaredModuleRole(t, "vpc.restart_probe.viewer", "Replica startup probe", domain.Rules{
		{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}},
	})
	require.NoError(t, moduleroles.NewRepoTxRunner(r.repo).RunInWriteTx(r.ctx, func(ctx context.Context, w moduleroles.RoleWriter) error {
		_, _, err := w.UpsertSystemRole(ctx, role)
		return err
	}))
	halves, err := kanamepg.NewCatalogRepo(r.runtime).ReadCatalogHalves(r.ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	revision := func() int64 {
		var n int64
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&n))
		return n
	}
	start := func() {
		v0 := revision()
		require.NoError(t, seed.BackfillOwnerBindingsWithFacts(r.ctx, r.runtime, facts))
		v1 := revision()
		verbs, err := seed.ReseedSystemRoleVerbs(r.ctx, r.repo, r.runtime, facts, nil)
		require.NoError(t, err)
		require.Positive(t, verbs.Pairs)
		v2 := revision()
		refs, err := seed.ReseedSystemRoleRuleRefs(r.ctx, r.repo, r.runtime, nil)
		require.NoError(t, err)
		require.Positive(t, refs.Refs)
		t.Logf("startup root increments: owner+selectors=%d verbs=%d rule-refs=%d", v1-v0, v2-v1, revision()-v2)
	}
	start()
	barrier := stageBarrier(t, "SELECT kaname.authority_protocol_enter")
	engine := bindingStageEngine(t, r, barrier)
	done := make(chan error, 1)
	go func() { done <- engine.ReconcileBinding(r.ctx, id) }()
	stageWait(t, r, barrier.reached)
	stageAssertBeforeEntry(t, r, barrier)
	before := stageEpochSource(t, r)
	start()
	after := stageEpochSource(t, r)
	close(barrier.release)
	require.NoError(t, <-done)
	require.Equal(t, before, after, "an unchanged system role must not invalidate the staged census")
	require.EqualValues(t, 1, barrier.stages.Load(), "replica startup forced the binding to rebuild")
	require.Equal(t, 2, stageCount(t, r, id))

	// After the enumeration but before the first write, a module replaces
	// the exact verb with a wildcard. The stored reference must be the NULL
	// anchor, never the obsolete list. Repeat in the reverse direction too.
	for _, verb := range []string{"*", "list"} {
		changed := declaredModuleRole(t, string(role.Name), string(role.Description), domain.Rules{
			{Module: "vpc", Resources: []string{"network"}, Verbs: []string{verb}},
		})
		probe := &restartRoleProbe{Repository: r.repo, before: func() {
			require.NoError(t, moduleroles.NewRepoTxRunner(r.repo).RunInWriteTx(r.ctx, func(ctx context.Context, w moduleroles.RoleWriter) error {
				if err := w.LockOwnerModule(ctx, "vpc"); err != nil {
					return err
				}
				_, modified, err := w.UpsertSystemRole(ctx, changed)
				require.True(t, modified)
				return err
			}))
		}}
		epoch := revision()
		_, err := seed.ReseedSystemRoleRuleRefs(r.ctx, probe, r.runtime, nil)
		require.NoError(t, err)
		require.Nil(t, probe.before)
		require.Greater(t, revision(), epoch, "a real rule edit must invalidate old snapshots")
		var exact bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `
			SELECT count(*)=1 AND bool_and(module='vpc' AND resource='network' AND coalesce(verb,'*')=$2)
			FROM kaname.role_rule_ref WHERE role_id=$1`, string(role.ID), verb).Scan(&exact))
		require.True(t, exact, "a stale enumeration replaced the current reference")
		start()
		require.NoError(t, r.runtime.QueryRow(r.ctx, `
			SELECT count(*)>0 AND bool_or(verb='list') AND (bool_or(verb='get')=($2::text='*'))
			FROM kaname.role_verb WHERE role_id=$1`, string(role.ID), verb).Scan(&exact))
		require.True(t, exact, "the effective verb set must follow the new rules")
		stable := stageEpochSource(t, r)
		start()
		require.Equal(t, stable, stageEpochSource(t, r))
	}

	// Restoring a missing FK target must still name the offending segment
	// and roll back both the prune and all earlier inserts of this role.
	for _, tc := range []struct{ resource, verb, problem string }{
		{"network", "missingverb", "verbs: missingverb is not a live verb of resource network"},
		{"zzmissing", "get", "resources: zzmissing is not a live platform resource"},
	} {
		before := stageEpochSource(t, r)
		w, err := r.repo.InstallationAuthorityWriter(r.ctx, kaname.AuthorityRole)
		require.NoError(t, err)
		_, _, _, readErr := w.RolesW().RulesForRegrain(r.ctx, role.ID)
		err = w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, []domain.RoleRuleRef{
			{Module: "vpc", Resource: "network", Verb: "get"},
			{Module: "vpc", Resource: tc.resource, Verb: tc.verb},
		})
		require.NoError(t, w.Rollback(r.ctx))
		require.NoError(t, readErr)
		require.ErrorContains(t, err, tc.problem)
		require.Equal(t, before, stageEpochSource(t, r))
		var preserved bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*)=1 AND bool_and(verb='list')
			FROM kaname.role_rule_ref WHERE role_id=$1`, string(role.ID)).Scan(&preserved))
		require.True(t, preserved)
	}
}

type restartRoleProbe struct {
	*kanamepg.Repository
	before func()
}

func (p *restartRoleProbe) InstallationAuthorityWriter(ctx context.Context, kind kaname.AuthorityOperation) (kaname.Writer, error) {
	if p.before != nil {
		p.before()
		p.before = nil
	}
	return p.Repository.InstallationAuthorityWriter(ctx, kind)
}
