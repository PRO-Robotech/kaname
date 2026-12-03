// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/stretchr/testify/require"
)

func TestSignedRegistryObjectRemovalOnly(t *testing.T) {
	for _, flavor := range []string{"static", "published"} {
		t.Run(flavor, func(t *testing.T) {
			f := newResourceParticipantFixture(t, false)
			ctx, pool := f.ctx, f.r.admin
			const typ = "registry.repositories"
			const liveID = "reg53eeeg3578y4ah0q9/team/live"
			const removedID = "reg53eeeg3578y4ah0q9/team/absent"
			const ledgerID = "reg53eeeg3578y4ah0q9/team/ledger-only"
			const model = "registry_repository"
			const protectedRoot = "reg53eeeg3578y4ah0g1"
			const protectedOutput = "reg53eeeg3578y4ah0g1/team/output"
			subject := "user:" + f.member
			object := model + ":" + removedID
			ledgerObject := model + ":" + ledgerID
			liveObject := model + ":" + liveID
			seedMirrorRow(t, ctx, pool, typ, liveID, f.scene.Project, f.scene.Account, nil, time.Now())
			seedMirrorRow(t, ctx, pool, "registry.registries", removedID, f.scene.Project, f.scene.Account, nil, time.Now())

			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(tx)
			_, err = tx.Exec(ctx, `
				INSERT INTO kaname.access_binding_target_members
					(binding_id,role_id,rule_fp,object_type,object_id,verification_status)
				SELECT b.id,b.role_id,v.fp,v.typ,v.id,v.status
				FROM kaname.access_bindings b CROSS JOIN (VALUES
					('active-one',$2::text,$3::text,'ACTIVE'),('active-two',$2,$3,'ACTIVE'),
					('pending',$2,$3,'PENDING_VERIFICATION'),('sibling','registry.registries',$3,'ACTIVE'),
					('live',$2,$4::text,'ACTIVE')
				) AS v(fp,typ,id,status) WHERE b.id=$1`, f.binding, typ, removedID, liveID)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
				INSERT INTO kaname.access_binding_emitted_tuples
					(binding_id, source, member_object_type, member_object_id, fga_user, relation, object)
				VALUES
					($1,'member',$2,$3,$6,'viewer',$7),
					($1,'member',$2,$3,$6,'editor',$7),
					($1,'member','registry.registries',$3,$6,'viewer',$7),
					($1,'member',$2,$4,$6,'viewer',$8),
					($1,'member',$2,$5,$6,'viewer',$9)`,
				f.binding, typ, removedID, ledgerID, liveID, subject, object, ledgerObject, liveObject)
			require.NoError(t, err)
			require.NoError(t, fga_outbox.EmitWriteTx(ctx, tx, []clients.RelationTuple{
				{User: subject, Relation: "viewer", Object: object},
				{User: subject, Relation: "editor", Object: object},
				{User: subject, Relation: "viewer", Object: ledgerObject},
				{User: subject, Relation: "viewer", Object: liveObject},
			}))
			// Preserve the owner scope of a deleted Registry label root and its
			// now-absent output. Only the root can discharge this generation.
			_, err = tx.Exec(ctx, `
				INSERT INTO kaname.resource_registration_scope (object_type,object_id,project_id,account_id)
				VALUES ('registry_registry',$1,$3,$4), ('registry_repository',$2,$3,$4)`,
				protectedRoot, protectedOutput, f.scene.Project, f.scene.Account)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
				WITH root AS (
					INSERT INTO kaname.authority_access_label_dirty_root (root_type,root_id,generation,new_labels)
					VALUES ('registry.registries',$1,gen_random_uuid(),'{}') RETURNING root_type,root_id,generation
				)
				INSERT INTO kaname.authority_access_label_dirty_fact
					(root_type,root_id,generation,object_type,object_id,relation,subject)
				SELECT root_type,root_id,generation,'registry_repository',$2,'viewer',$3 FROM root`,
				protectedRoot, protectedOutput, subject)
			require.NoError(t, err)
			require.NoError(t, tx.Commit(ctx))

			ctx, full, bundle := fullRegistryResourceContract(t, f.r, ctx, flavor == "published")
			runner, err := kanamepg.NewResourceDecisionRunner(ctx, full, bundle, f.gate)
			require.NoError(t, err)
			engine, err := runner.NewObjectReconciler(nil)
			require.NoError(t, err)
			var helperVisible bool
			require.NoError(t, f.r.runtime.QueryRow(ctx, `SELECT has_function_privilege(session_user,
			 'kaname._authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','EXECUTE')`).Scan(&helperVisible))
			require.False(t, helperVisible)

			count := func(query string, args ...any) int {
				t.Helper()
				var found int
				require.NoError(t, pool.QueryRow(ctx, query, args...).Scan(&found))
				return found
			}
			journal := func(kind string) int {
				return count(`SELECT count(*) FROM kaname.fga_outbox WHERE event_type=$1 AND payload->>'object'=ANY($2)`,
					kind, []string{object, ledgerObject, liveObject})
			}
			members := func(id string) int {
				return count(`SELECT count(*) FROM kaname.access_binding_target_members
					WHERE binding_id=$1 AND object_id=$2`, f.binding, id)
			}
			writes, deletes := journal(fga_outbox.EventTypeWrite), journal(fga_outbox.EventTypeDelete)
			require.Equal(t, 2, factsOn(t, ctx, pool, subject, model, removedID))

			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, liveID))
			require.Equal(t, 1, members(liveID))
			require.Equal(t, 1, ledgerRowsOn(t, ctx, pool, f.binding, liveObject))
			require.Equal(t, writes, journal(fga_outbox.EventTypeWrite))
			require.Equal(t, deletes, journal(fga_outbox.EventTypeDelete))

			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, removedID))
			require.Equal(t, 2, members(removedID), "pending member and sibling coordinate survive")
			require.Equal(t, 1, ledgerRowsOn(t, ctx, pool, f.binding, object), "other coordinate still claims the fact")
			require.Equal(t, 1, factsOn(t, ctx, pool, subject, model, removedID), "fold keeps the still-held fact")
			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, ledgerID))
			require.Zero(t, ledgerRowsOn(t, ctx, pool, f.binding, ledgerObject))
			require.Zero(t, factsOn(t, ctx, pool, subject, model, ledgerID))
			require.Equal(t, writes, journal(fga_outbox.EventTypeWrite))
			require.Equal(t, deletes+2, journal(fga_outbox.EventTypeDelete))

			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, removedID))
			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, ledgerID))
			require.Equal(t, deletes+2, journal(fga_outbox.EventTypeDelete))

			require.ErrorIs(t, engine.ReconcileRegistryRemoval(ctx, typ, protectedOutput), kaname.ErrAccessLabelReconcilePending)
			pending := func() int {
				t.Helper()
				return count(`SELECT count(*) FROM kaname.authority_access_label_dirty_root
					WHERE root_type='registry.registries' AND root_id=$1`, protectedRoot)
			}
			require.Equal(t, 1, pending())
			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, "registry.registries", protectedRoot))
			require.Zero(t, pending())
			resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, protectedOutput))
			require.Equal(t, writes, journal(fga_outbox.EventTypeWrite))
			require.Equal(t, deletes+2, journal(fga_outbox.EventTypeDelete))
		})
	}
}

func fullRegistryResourceContract(t *testing.T, r protocolRig, ctx context.Context, published bool, parts ...modulecatalog.PublishedPart) (context.Context, *kanamepg.Repository, *granteffect.Bundle) {
	t.Helper()
	full, contract := fullContractActivate(t, r)
	if !published {
		return contract.Context(ctx), full, r.bundle
	}
	publication, err := lifecycleOwner(r).BootstrapCatalogPublication(ctx, r.bundle, parts)
	require.NoError(t, err)
	snapshot, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(ctx)
	require.NoError(t, err)
	ctx, err = authzsnapshot.WithContext(ctx, &snapshot)
	require.NoError(t, err)
	contract, err = kanamepg.NewPublishedFullWriterContract(ctx, r.repo, publication)
	require.NoError(t, err)
	full, err = r.repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	return contract.Context(ctx), full, publication.Bundle
}
