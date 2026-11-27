// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const userUnblockOwnerPrepare = `SELECT kaname._authority_user_unblock_prepare_v1($1,$2,$3,$4,$5::uuid,$6,$7)`

func TestUserUnblockOwnerPreparation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	actor := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-preparation-actor")
	// The shared rig's historical account IDs are not exact IAM IDs.
	r.a = string(seedAccount(t, r.ctx, owner, "unblock-home", domain.UserID(actor)).ID)
	r.b = string(seedAccount(t, r.ctx, owner, "unblock-other", domain.UserID(actor)).ID)
	target := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-preparation-target")
	group := seedGroupID(t, r.ctx, r.admin, r.a, "unblock-holder")
	directBinding := groupLifecycleBinding(t, r, r.a, target, "unblock_direct",
		domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	seedClusterAdmin(t, r.ctx, r.admin, domain.UserID(target))
	groupSpeaker := domain.FGASubjectRef("group", group)
	roleless := ids.NewID(domain.PrefixAccessBinding)
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id IN ($1,$2)`, actor, target)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.accounts SET owner_user_id=$1 WHERE id=$2`, target, r.a)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state) VALUES($1,$2,$3,'PENDING')`,
		ids.NewHyphenID("mbr"), target, r.b)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$2)`, group, target)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, bindingset.With(`INSERT INTO kaname.access_bindings
	  (id,subject_type,subject_id,resource_type,resource_id,granted_relation,is_system,status)
	  VALUES($1,'group',$2,'account',$3,'viewer',true,'ACTIVE')`), roleless, group, r.a)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples(binding_id,fga_user,relation,object)
	    VALUES($1,$2,'viewer','account:'||$3)`, roleless, groupSpeaker, r.a)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + target, Relation: "member", Object: "group:" + group},
		{User: "user:" + target, Relation: "owner", Object: "account:" + r.a},
		{User: "user:" + target, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: groupSpeaker, Relation: "viewer", Object: "account:" + r.a},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + target},
		{User: "account:" + r.b, Relation: "account", Object: "iam_user:" + target},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.b},
	}))
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET invite_status='BLOCKED' WHERE id=$1`, target)
	require.NoError(t, err)
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, kanamepg.NewUserTokenRevocationRepo(r.admin).UpsertRevokeAll(r.ctx, domain.UserTokenRevocation{
		UserID: domain.UserID(target), RevokeBefore: time.Now().UTC(), Reason: domain.RevokeReasonIdentityBlocked,
	}, domain.UserID(actor)))

	caller := declarerCtx(r.ctx, actor)
	ops := operations.NewRepo(r.runtime, "kaname")
	op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, op))
	unrelated, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Block user",
		&iamv1.BlockUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, unrelated))
	terminal, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, terminal))
	require.NoError(t, ops.MarkDone(caller, terminal.ID, nil))

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	var runtimeExecute, seatExecute bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1,
	      'kaname._authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)','EXECUTE'),
	    has_function_privilege($2,'kaname._authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)','EXECUTE')`,
		r.role, seatName).Scan(&runtimeExecute, &seatExecute))
	require.False(t, runtimeExecute)
	require.False(t, seatExecute)
	for _, login := range []string{r.role, seatName, "public"} {
		var acl bool
		if login == "public" {
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM pg_catalog.pg_proc f
			  CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(f.proacl,pg_catalog.acldefault('f',f.proowner))) a
			  WHERE f.oid='kaname._authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)'::regprocedure
			    AND a.grantee=0)`).Scan(&acl))
		} else {
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1,
			    'kaname._authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)','EXECUTE')`, login).Scan(&acl))
		}
		require.False(t, acl, login)
	}
	const unrelatedNonce = "00000000-0000-0000-0000-000000000001"
	_, err = r.runtime.Exec(r.ctx, userUnblockOwnerPrepare, op.ID, "user", actor, target, unrelatedNonce, 0, "")
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seat.Exec(r.ctx, userUnblockOwnerPrepare, op.ID, "user", actor, target, unrelatedNonce, 0, "")
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, userUnblockOwnerPrepare, op.ID, "user", actor, target, unrelatedNonce, 0, "")
	requireAccessDefinitionSQLState(t, err, "42501")

	memOwnerState := func() string {
		t.Helper()
		var snapshot string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
		  (SELECT to_jsonb(u) FROM ONLY kaname.users u WHERE id=$1),
		  (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.account_id) FROM ONLY kaname.memberships m WHERE user_id=$1),
		  (SELECT to_jsonb(c) FROM ONLY kaname.user_token_revocations c WHERE user_id=$1),
		  (SELECT to_jsonb(c) FROM ONLY kaname.minted_token_revocations c WHERE subject=$1),
		  (SELECT count(*) FROM ONLY kaname.audit_outbox
		    WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=$1))::text`, target).Scan(&snapshot))
		return snapshot
	}
	before := memOwnerState()
	identity := r.bundle.Identity()
	enter := func(t *testing.T, tx pgx.Tx, full bool, kind string) string {
		t.Helper()
		var population []byte
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
		  FROM kaname.authority_policy_population_read(100000)`).Scan(&population))
		query := `SELECT kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,$1,$2,$3,$4,'participant',$5::jsonb)`
		if full {
			query = `SELECT kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,$1,$2,$3,$4,'decision',$5::jsonb)`
		}
		_, err := tx.Exec(r.ctx, query, kind, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, population)
		require.NoError(t, err)
		var nonce string
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.authority_protocol_attestation()->>'nonce'`).Scan(&nonce))
		return nonce
	}
	check := func(t *testing.T, full bool, revision int64, digest string) {
		t.Helper()
		conn, err := r.admin.Acquire(r.ctx)
		require.NoError(t, err)
		defer conn.Release()
		tx, err := conn.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		nonce := enter(t, tx, full, "identity")
		var observed []byte
		require.NoError(t, tx.QueryRow(r.ctx, userUnblockOwnerPrepare, op.ID, "user", actor, target, nonce, revision, digest).Scan(&observed))
		var evidence struct {
			Request, Actor, Target, Home, Status string
			Members                              []struct {
				Account, State string
				HomeSync       bool `json:"home_sync"`
			} `json:"membership_rows"`
			Paths        []struct{ Speaker string }          `json:"reverse_account_facts"`
			Clusters     []struct{ Account, Speaker string } `json:"cluster_facts"`
			UserCutoff   *struct{ SHA256 string }            `json:"user_cutoff"`
			MintedCutoff *struct{ SHA256 string }            `json:"minted_cutoff"`
		}
		require.NoError(t, json.Unmarshal(observed, &evidence))
		require.Equal(t, [5]string{op.ID, actor, target, r.a, "BLOCKED"},
			[5]string{evidence.Request, evidence.Actor, evidence.Target, evidence.Home, evidence.Status})
		members := make(map[string]string)
		for _, m := range evidence.Members {
			require.False(t, m.HomeSync)
			members[m.Account] = m.State
		}
		require.Equal(t, map[string]string{r.a: "ACTIVE", r.b: "PENDING"}, members)
		require.Len(t, evidence.Paths, 2)
		require.ElementsMatch(t, []string{"account:" + r.a, "account:" + r.b},
			[]string{evidence.Paths[0].Speaker, evidence.Paths[1].Speaker})
		require.Len(t, evidence.Clusters, 2)
		require.ElementsMatch(t, []string{r.a, r.b}, []string{evidence.Clusters[0].Account, evidence.Clusters[1].Account})
		for _, c := range evidence.Clusters {
			require.Equal(t, "cluster:"+domain.ClusterSingletonID, c.Speaker)
		}
		require.NotNil(t, evidence.UserCutoff)
		require.NotNil(t, evidence.MintedCutoff)
		require.Len(t, evidence.UserCutoff.SHA256, 64)
		require.Len(t, evidence.MintedCutoff.SHA256, 64)
		var held bool
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY pg_temp.kaname_user_unblock_pending
		  WHERE nonce=$1::uuid AND backend=pg_backend_pid() AND transaction_id=pg_current_xact_id_if_assigned()
		    AND invoker=session_user::regrole AND revision=$2 AND digest=$3 AND evidence=$4::jsonb
		    AND identity->>'consumer_finalized'='false')`, nonce, revision, digest, observed).Scan(&held))
		require.True(t, held)
		_, err = tx.Exec(r.ctx, "SAVEPOINT replay")
		require.NoError(t, err)
		_, err = tx.Exec(r.ctx, userUnblockOwnerPrepare, op.ID, "user", actor, target, nonce, revision, digest)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = tx.Exec(r.ctx, "ROLLBACK TO SAVEPOINT replay")
		require.NoError(t, err)
		read, err := kanamepg.CaptureUserUnblockHeldSourcesForTest(r.ctx, tx, r.bundle, domain.UserID(target), nonce)
		require.NoError(t, err)
		_, err = read(r.ctx)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)

		var finalizedAt time.Time
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
		    kaname.authority_policy_epoch_read(ARRAY['*']),ARRAY[]::text[],
		    (SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
		       FROM kaname.authority_policy_population_read(100000)),100000)`).Scan(&finalizedAt))
		sources, err := read(r.ctx)
		require.NoError(t, err)
		require.True(t, finalizedAt.Equal(sources.At))
		require.Equal(t, 2, sources.ReversePaths)
		require.Len(t, sources.Groups, 1)
		require.Equal(t, domain.GroupID(group), sources.Groups[0].ID)
		require.Len(t, sources.Bindings, 2)
		for _, binding := range sources.Bindings {
			switch binding.Binding.ID {
			case directBinding:
				require.NotNil(t, binding.Role)
				require.Equal(t, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)}, binding.Recipient)
			case domain.AccessBindingID(roleless):
				require.Nil(t, binding.Role)
				require.Equal(t, "viewer", binding.Binding.GrantedRelation)
				require.Equal(t, domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(group)}, binding.Recipient)
			default:
				t.Fatalf("unexpected binding %s", binding.Binding.ID)
			}
		}
		require.Equal(t, 1, sources.ProjectedRoles)
		require.Equal(t, 1, sources.LiveFoldedFacts)
		require.Len(t, sources.Direct, 3)
		require.Equal(t, kaname.CanonicalUserSelf, sources.Direct[0].SourceKind)
		require.Equal(t, kaname.CanonicalAccountOwner, sources.Direct[1].SourceKind)
		require.Equal(t, domain.AccountID(r.a), sources.Direct[1].AccountID)
		require.Equal(t, kaname.CanonicalClusterAdmin, sources.Direct[2].SourceKind)
		require.NoError(t, tx.Commit(r.ctx))
		require.NoError(t, conn.QueryRow(r.ctx, `SELECT to_regclass('pg_temp.kaname_user_unblock_pending') IS NULL`).Scan(&held))
		require.True(t, held, "the evidence disappears at commit")
		require.Equal(t, before, memOwnerState(), "owner preparation leaves business rows intact")
	}
	t.Run("prepared", func(t *testing.T) {
		check(t, false, 0, "")
	})
	t.Run("exact-request-and-nonce", func(t *testing.T) {
		for _, bad := range []struct{ name, request, actor, nonce string }{
			{"nonce", op.ID, actor, unrelatedNonce},
			{"actor", op.ID, target, ""},
			{"request-kind", unrelated.ID, actor, ""},
			{"terminal-request", terminal.ID, actor, ""},
		} {
			t.Run(bad.name, func(t *testing.T) {
				tx := tokenStorageTx(t, r.ctx, r.admin)
				nonce := enter(t, tx, false, "identity")
				if bad.nonce != "" {
					nonce = bad.nonce
				}
				_, err := tx.Exec(r.ctx, userUnblockOwnerPrepare, bad.request, "user", bad.actor, target, nonce, 0, "")
				requireAccessDefinitionSQLState(t, err, "42501")
			})
		}
	})
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		check(t, false, 0, "")
	})
	t.Run("static-full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		fullContractActivate(t, r)
		check(t, true, 0, "")
	})
	t.Run("published-full", func(t *testing.T) {
		published, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		check(t, true, published.Revision, published.Digest)
	})
}
