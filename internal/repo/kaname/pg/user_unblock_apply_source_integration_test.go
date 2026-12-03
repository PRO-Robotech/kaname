// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockOwnerApplySources(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-apply-account-owner")
	r.a = string(seedAccount(t, r.ctx, owner, "unblock-apply-home", domain.UserID(holder)).ID)
	target := seedMemberUser(t, r.ctx, r.admin, r.a, "unblock-apply-person")
	exact := seedSAID(t, r.ctx, r.admin, r.a, "unblock-apply-exact")
	other := seedSAID(t, r.ctx, r.admin, r.a, "unblock-apply-other")
	nonOperator := seedSAID(t, r.ctx, r.admin, r.a, "unblock-apply-no-method")
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	declare := func(key string) string {
		d, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: r.a, Module: "iam", Resource: "user", Key: key, Values: []string{"allowed"},
		})
		require.NoError(t, err)
		return d.ID
	}
	want, sibling := declare("unblock-apply-exact"), declare("unblock-apply-other")
	targetBinding := seedMetadataActualApplyForSubject(t, r,
		domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)}, scope, "unblock_wanted_apply", nil, want)
	for _, actor := range []struct{ id, name, definition string }{
		{exact, "unblock_exact_apply", want},
		{other, "unblock_other_apply", sibling},
	} {
		seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(actor.id)},
			scope, domain.RoleName(actor.name), nil, actor.definition)
	}
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp(),invite_status='BLOCKED' WHERE id=$1`, target)
	require.NoError(t, err)
	// Home mirror repair is part of the effect. Reparenting is forbidden.
	_, err = seed.Exec(r.ctx, `UPDATE kaname.memberships SET state='PENDING' WHERE user_id=$1 AND account_id=$2`, target, r.a)
	require.NoError(t, err)
	admin := kanamepg.NewClusterAdminGrantWriter(r.admin)
	for _, actor := range []string{exact, other} {
		_, created, err := admin.Grant(r.ctx, seed, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(actor), holder)
		require.NoError(t, err)
		require.True(t, created)
	}
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "service_account:" + exact, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "service_account:" + other, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
		{User: "user:" + target, Relation: "subject", Object: "iam_user:" + target},
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + target},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, kanamepg.NewUserTokenRevocationRepo(r.admin).UpsertRevokeAll(r.ctx, domain.UserTokenRevocation{
		UserID: domain.UserID(target), RevokeBefore: time.Now().UTC(), Reason: domain.RevokeReasonIdentityBlocked,
	}, domain.UserID(holder)))

	ops := operations.NewRepo(r.runtime, "kaname")
	requests := make(map[string]string)
	for _, id := range []string{exact, other} {
		caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: id})
		op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
			&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
		require.NoError(t, err)
		require.NoError(t, ops.Create(caller, op))
		requests[id] = op.ID
	}
	effects := func(t *testing.T) string {
		t.Helper()
		var image string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
		    (SELECT to_jsonb(u) FROM ONLY kaname.users u WHERE u.id=$1),
		    (SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM ONLY kaname.operations o WHERE o.id=ANY($2::text[])),
		    (SELECT count(*) FROM ONLY kaname.audit_outbox),
		    (SELECT count(*) FROM ONLY kaname.resource_journal),
		    (SELECT to_jsonb(m) FROM ONLY kaname.memberships m WHERE m.user_id=$1 AND m.account_id=$3),
		    (SELECT count(*) FROM ONLY kaname.user_token_revocations),
		    (SELECT count(*) FROM ONLY kaname.minted_token_revocations))::text`, target, []string{requests[exact], requests[other]}, r.a).Scan(&image))
		return image
	}
	var runtimeCanExecute bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1,
	  'kaname._authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
	  'EXECUTE')`, r.role).Scan(&runtimeCanExecute))
	require.False(t, runtimeCanExecute)
	before := effects(t)
	check := func(t *testing.T, full bool, revision int64, digest string) {
		t.Helper()
		run := func(id string) error {
			caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: id})
			caller = callerorigin.With(caller, callerorigin.PresentedCredential)
			machine := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}
			return kanamepg.ProbeUserUnblockApplySourcesForTest(caller, owner, r.bundle, machine,
				domain.UserID(target), requests[id], targetBinding, full, revision, digest)
		}
		t.Run("machine-exact-definition", func(t *testing.T) {
			require.NoError(t, run(exact), "the actual held binding/projection/definition source passes without human ACR")
			require.Equal(t, before, effects(t))
		})
		t.Run("machine-sibling-definition", func(t *testing.T) {
			err := run(other)
			require.True(t, errors.Is(err, iamerr.ErrPermissionDenied) || errors.Is(err, kaname.ErrCapturedProducerInsufficient),
				"cluster admin and a sibling Apply must not grant the exact definition: %v", err)
			require.Equal(t, before, effects(t))
		})
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	t.Run("prepared", func(t *testing.T) { check(t, false, 0, "") })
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
		// Earlier protocol profiles must not consume the published profile's budget.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		r.ctx = ctx
		published, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		check(t, true, published.Revision, published.Digest)
		t.Run("atomic-effect", func(t *testing.T) {
			run := func(id string, commit bool) error {
				sub := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}
				caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: id})
				caller = callerorigin.With(caller, callerorigin.PresentedCredential)
				return kanamepg.ProbeUserUnblockOwnerEffectForTest(caller, owner, r.bundle, sub, domain.UserID(target),
					requests[id], targetBinding, true, published.Revision, published.Digest, commit)
			}
			var priorJournal int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.resource_journal
				WHERE resource_kind='iam_user' AND resource_id=$1 AND event_type='UPDATED'`, target).Scan(&priorJournal))
			readCutoffs := func() string {
				t.Helper()
				var image string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
					(SELECT to_jsonb(c) FROM ONLY kaname.user_token_revocations c WHERE c.user_id=$1),
					(SELECT to_jsonb(c) FROM ONLY kaname.minted_token_revocations c WHERE c.subject=$1))::text`, target).Scan(&image))
				return image
			}
			priorCutoffs := readCutoffs()
			require.Error(t, run(other, true))
			require.Equal(t, before, effects(t))
			require.NoError(t, run(exact, false))
			require.Equal(t, before, effects(t), "rollback after the body preserves every effect row")
			require.NoError(t, run(exact, true))

			var status, membership string
			var audit, journal int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			  (SELECT invite_status FROM ONLY kaname.users WHERE id=$1),
			  (SELECT state FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2),
			  (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked'
			  AND tenant_account_id=$2 AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$3),
			  (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user'
			  AND resource_id=$1 AND event_type='UPDATED')`, target, r.a, exact).Scan(&status, &membership, &audit, &journal))
			require.Equal(t, "ACTIVE", status)
			require.Equal(t, "ACTIVE", membership)
			require.Equal(t, 1, audit)
			require.Equal(t, priorJournal+1, journal)
			require.Equal(t, priorCutoffs, readCutoffs())
			op, err := ops.Get(r.ctx, requests[exact])
			require.NoError(t, err)
			require.True(t, op.Done)
			require.Nil(t, op.Error)
			var user iamv1.User
			require.NoError(t, op.Response.UnmarshalTo(&user))
			require.Equal(t, target, user.GetId())
			require.Equal(t, iamv1.User_ACTIVE, user.GetInviteStatus())
			otherOp, err := ops.Get(r.ctx, requests[other])
			require.NoError(t, err)
			require.False(t, otherOp.Done)
			after := effects(t)
			require.Error(t, run(exact, true), "a consumed pending operation cannot write again")
			require.Equal(t, after, effects(t))
		})
		t.Run("active-noop-mints-audit-without-physical-user-or-journal-write", func(t *testing.T) {
			makeRequest := func(id string) string {
				caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: id})
				op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
					&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
				require.NoError(t, err)
				require.NoError(t, ops.Create(caller, op))
				return op.ID
			}
			run := func(id, request string) error {
				sub := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}
				caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: id})
				caller = callerorigin.With(caller, callerorigin.PresentedCredential)
				return kanamepg.ProbeUserUnblockOwnerEffectForTest(caller, owner, r.bundle, sub, domain.UserID(target),
					request, targetBinding, true, published.Revision, published.Digest, true)
			}
			read := func() (string, int, int) {
				t.Helper()
				var rows string
				var audits, journal int
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
				 jsonb_build_array(u.xmin::text,u.ctid::text,to_jsonb(u),
				   (SELECT jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m))
				    FROM ONLY kaname.memberships m WHERE m.user_id=$1 AND m.account_id=$2))::text,
				 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=$1),
				 (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1)
				 FROM ONLY kaname.users u WHERE u.id=$1`, target, r.a).Scan(&rows, &audits, &journal))
				return rows, audits, journal
			}
			beforeRows, beforeAudit, beforeJournal := read()
			denied := makeRequest(nonOperator)
			require.Error(t, run(nonOperator, denied))
			rows, audit, journal := read()
			require.Equal(t, beforeRows, rows)
			require.Equal(t, beforeAudit, audit)
			require.Equal(t, beforeJournal, journal)
			op, err := ops.Get(r.ctx, denied)
			require.NoError(t, err)
			require.False(t, op.Done)

			// The exact Apply source was necessary for the BLOCKED transition,
			// but a fresh same-state request carries no such Grant delta.
			repeat := makeRequest(other)
			require.NoError(t, run(other, repeat))
			rows, audit, journal = read()
			require.Equal(t, beforeRows, rows)
			require.Equal(t, beforeAudit+1, audit)
			require.Equal(t, beforeJournal, journal)
			op, err = ops.Get(r.ctx, repeat)
			require.NoError(t, err)
			require.True(t, op.Done)
			require.Nil(t, op.Error)
			var user iamv1.User
			require.NoError(t, op.Response.UnmarshalTo(&user))
			require.Equal(t, iamv1.User_ACTIVE, user.GetInviteStatus())
			require.Error(t, run(other, repeat))
			_, afterReplay, _ := read()
			require.Equal(t, audit, afterReplay)

		})
	})
}
