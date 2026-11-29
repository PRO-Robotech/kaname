// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleseed_test

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func compileSignedFixture(t *testing.T, raw string) *moduleseed.SignedPlan {
	t.Helper()
	doc := manifest.DeliveredDocument{Manifest: load(t, raw), Bytes: []byte(raw)}
	plan, err := moduleseed.CompileSignedPlan(t.Context(), doc)
	require.NoError(t, err)
	return plan
}

func TestSignedPlanEmitsTheSameOrderedWritesAsApply(t *testing.T) {
	raw := string(installruntime.NewRIDDeliveryFixture().First)
	raw = strings.Replace(raw, "subjects: [{type: group, name: ridfirst-readers}]",
		"subjects: [{type: group, name: ridfirst-readers}, {type: serviceAccount, name: svc-ridfirst}]", 1)
	raw = strings.Replace(raw, "  joins:", `    - subjects: [{type: group, name: ridfirst-readers}]
      grantedRelation: fga_writer
      scopeType: iam.cluster
      scopeId: cluster_root
      target: allInScope
  joins:`, 1)
	m := load(t, raw)
	w := &recordingWriter{changed: true}
	tx := &recordingTx{w: w}
	census, err := moduleseed.NewApplier(tx).ApplyAll(t.Context(), []*manifest.Manifest{m})
	require.NoError(t, err)
	require.Equal(t, 1, tx.txs)
	require.Equal(t, []string{
		"sa system/svc-ridfirst",
		"group system/ridfirst-readers",
		"join system/svc-ridfirst → system/module-relation-writers",
		"role group system/ridfirst-readers ridfirst.reader @cluster:cluster_root",
		"role serviceAccount system/svc-ridfirst ridfirst.reader @cluster:cluster_root",
		"relation group system/ridfirst-readers fga_writer @cluster:cluster_root",
	}, w.calls)

	plan, err := moduleseed.CompileSignedPlan(t.Context(), manifest.DeliveredDocument{Manifest: m, Bytes: []byte(raw)})
	require.NoError(t, err)
	require.Equal(t, "ridfirst", plan.Module())
	require.Equal(t, m.Digest(), plan.DocumentDigest())
	require.Equal(t, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw))), plan.RawDigest())
	require.JSONEq(t, `[
{"kind":"upsert_service_account","account":"system","name":"svc-ridfirst","description":"Independent installation issuer"},
{"kind":"upsert_group","account":"system","name":"ridfirst-readers","description":"Independent installation readers"},
{"kind":"join_group","sa_account":"system","sa_name":"svc-ridfirst","group_account":"system","group_name":"module-relation-writers"},
{"kind":"grant_role","subject_kind":"group","subject_account":"system","subject_name":"ridfirst-readers","scope_kind":"cluster","scope_id":"cluster_root","role_id":"ridfirst.reader"},
{"kind":"grant_role","subject_kind":"serviceAccount","subject_account":"system","subject_name":"svc-ridfirst","scope_kind":"cluster","scope_id":"cluster_root","role_id":"ridfirst.reader"},
{"kind":"grant_relation","subject_kind":"group","subject_account":"system","subject_name":"ridfirst-readers","scope_kind":"cluster","scope_id":"cluster_root","granted_relation":"fga_writer"}
]`, string(plan.ActionsJSON()))
	require.Equal(t, moduleseed.Report{
		Module: "ridfirst", DeclaredAccounts: 1, DeclaredGroups: 1, DeclaredJoins: 1, DeclaredGrants: 2,
	}, plan.Report())
	require.Equal(t, 3, census.Reports[0].WrittenGrants)

	payload := plan.ActionsJSON()
	digest := sha256.Sum256(append([]byte("kaname/module-seed/effect/v1\x00ridfirst\x00"), payload...))
	require.Equal(t, fmt.Sprintf("sha256:%x", digest), plan.EffectDigest())
	payload[0] = '!'
	require.Equal(t, byte('['), plan.ActionsJSON()[0])
}

func TestSignedPlanEffectStableAcrossRID02Staging(t *testing.T) {
	fixture := installruntime.NewRIDDeliveryFixture()
	for _, raw := range []string{string(fixture.First), string(fixture.Second)} {
		full := compileSignedFixture(t, raw)
		t.Run(full.Module(), func(t *testing.T) {
			// RID02 stages the same module seed without installation delegations.
			var stagingDoc map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(raw), &stagingDoc))
			seed, ok := stagingDoc["seed"].(map[string]any)
			require.True(t, ok)
			require.Contains(t, seed, "grantDelegations")
			delete(seed, "grantDelegations")
			staged, err := yaml.Marshal(stagingDoc)
			require.NoError(t, err)
			withoutDelegations := compileSignedFixture(t, string(staged))
			require.Equal(t, full.EffectDigest(), withoutDelegations.EffectDigest())
			require.Equal(t, full.ActionsJSON(), withoutDelegations.ActionsJSON())
			require.NotEqual(t, full.DocumentDigest(), withoutDelegations.DocumentDigest())
			require.NotEqual(t, full.RawDigest(), withoutDelegations.RawDigest())

			delegationsChanged := compileSignedFixture(t, strings.Replace(raw,
				"SUBJECT_TYPE_SERVICE_ACCOUNT", "SUBJECT_TYPE_USER", 1))
			require.Equal(t, full.EffectDigest(), delegationsChanged.EffectDigest())
			require.NotEqual(t, full.DocumentDigest(), delegationsChanged.DocumentDigest())

			noteChanged := compileSignedFixture(t, strings.Replace(raw,
				"Fixture uses the existing module registration mechanism", "Fixture uses an existing cluster group", 1))
			require.Equal(t, full.EffectDigest(), noteChanged.EffectDigest())
			require.NotEqual(t, full.DocumentDigest(), noteChanged.DocumentDigest())

			whitespaceChanged := compileSignedFixture(t, "\n"+raw+"\n")
			require.Equal(t, full.EffectDigest(), whitespaceChanged.EffectDigest())
			require.Equal(t, full.DocumentDigest(), whitespaceChanged.DocumentDigest())
			require.NotEqual(t, full.RawDigest(), whitespaceChanged.RawDigest())
		})
	}
}

func TestSignedPlanEffectChangesWithWritableActions(t *testing.T) {
	raw := string(installruntime.NewRIDDeliveryFixture().First)
	baseline := compileSignedFixture(t, raw)
	for _, tc := range []struct{ name, from, to string }{
		{"account description", "Independent installation issuer", "Updated installation issuer"},
		{"group description", "Independent installation readers", "Updated installation readers"},
		{"join target", "name: module-relation-writers", "name: another-relation-writers"},
		{"grant", "roleId: ridfirst.reader", "grantedRelation: fga_writer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := compileSignedFixture(t, strings.Replace(raw, tc.from, tc.to, 1))
			require.NotEqual(t, baseline.ActionsJSON(), changed.ActionsJSON())
			require.NotEqual(t, baseline.EffectDigest(), changed.EffectDigest())
		})
	}
}

func TestSignedPlanDistinguishesAbsentAndEmptySeed(t *testing.T) {
	const base = "apiVersion: iam/v1\nmodule: compute\nresources: []\n"
	require.Nil(t, compileSignedFixture(t, base))
	plan := compileSignedFixture(t, base+"seed: {}\n")
	require.NotNil(t, plan)
	require.Equal(t, "[]", string(plan.ActionsJSON()))
	require.Equal(t, moduleseed.Report{Module: "compute"}, plan.Report())
	otherModule := compileSignedFixture(t, strings.Replace(base, "compute", "storage", 1)+"seed: {}\n")
	require.NotEqual(t, plan.EffectDigest(), otherModule.EffectDigest())
}
