// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

// Exercises only the operator authority check on a real, scoped decision
// writer. This deliberately does not pretend the public command already exists.
const suspensionRelation = "identity_suspender"

func openOperatorCheck(ctx context.Context, r protocolRig, operator, account string) (kaname.SemanticAuthorityWriter, error) {
	intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityResource, Bundle: r.bundle, Plan: authorityAccounts(account), Owners: []kaname.AuthorityOwnerRef{{Kind: "account", ID: account}}}
	read := kaname.SemanticReadIntent{Actor: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(operator)}, Native: []kaname.SemanticNativeQuestion{{Relation: suspensionRelation, Object: "account:" + account}}}
	return r.repo.PreparedAuthorityDecisionWriter(ctx, intent, read)
}

func verifyOperatorSource(ctx context.Context, r protocolRig, operator, account string) (bool, error) {
	w, err := openOperatorCheck(ctx, r, operator, account)
	if err != nil {
		return false, err
	}
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	f := w.AuthorityFence()
	if f.Mode() != kaname.AuthorityFenceAccounts || len(f.Accounts()) != 1 || f.Accounts()[0] != domain.AccountID(account) {
		return false, kaname.ErrInvalidAuthorityFencePlan
	}
	return w.SemanticRelationChecker().Check(ctx, "user:"+operator, suspensionRelation, "account:"+account)
}

func prepareSuspensionOperator(t *testing.T, suspended bool) (clusterParticipantFixture, string) {
	t.Helper()
	f := newClusterParticipantFixture(t, false)
	r := f.r
	actor := seedMemberUser(t, r.ctx, r.admin, r.a, "suspension-operator")
	_, err := r.admin.Exec(r.ctx, "UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1", actor)
	require.NoError(t, err)

	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	if suspended {
		// Gen1 fixture. Only the owner sets up the pre-existing suspension.
		tx, e := r.admin.Begin(r.ctx)
		require.NoError(t, e)
		defer func() { _ = tx.Rollback(r.ctx) }()
		in := r.intent(r.a)
		in.Kind = kaname.AuthorityResource
		r.enter(t, tx, in, "participant")
		tag, e := tx.Exec(r.ctx, "UPDATE kaname.authority_account_access_state SET suspended=true,revision=1 WHERE account_id=$1 AND revision=0", r.a)
		require.NoError(t, e)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.NoError(t, tx.Commit(r.ctx))
	}
	return f, actor
}

func TestAccountSuspensionOperatorAuthority(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, suspended := range []bool{false, true} {
		name := "Suspend"
		if suspended {
			name = "Resume"
		}
		t.Run(name, func(t *testing.T) {
			f, operator := prepareSuspensionOperator(t, suspended)
			r := f.r
			ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
			defer cancel()
			decision := func(who string, want bool) {
				t.Helper()
				ok, err := verifyOperatorSource(ctx, r, who, r.a)
				require.NoError(t, err)
				require.Equal(t, want, ok)
			}
			decision(operator, false)
			decision(bindingPublicOwner(t, r), false)
			op, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_USER, operator)
			require.NoError(t, err)
			require.True(t, op.GetDone())
			require.Nil(t, op.GetError())
			f.native(t, operator, true)
			decision(operator, true)

			decision(bindingPublicOwner(t, r), false)
			op, err = f.revoke.Execute(declarerCtx(ctx, f.keeper), iamv1.ClusterGrantSubjectType_USER, operator)
			require.NoError(t, err)
			require.True(t, op.GetDone())
			require.Nil(t, op.GetError())
			f.native(t, operator, false)
			decision(operator, false)
			require.Equal(t, 2, f.auditCount(t, operator))
		})
	}
}
