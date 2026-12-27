// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type inviteConfirmationProducerRollbackStore struct {
	admissionVerificationStore
	afterBody func() error
}

func (s inviteConfirmationProducerRollbackStore) RunVerificationWrite(ctx context.Context, user domain.UserID, purpose humansession.VerificationWritePurpose, body func(context.Context, humansession.VerificationWriter) error) error {
	return s.admissionVerificationStore.RunVerificationWrite(ctx, user, purpose, func(ctx context.Context, w humansession.VerificationWriter) error {
		if err := body(ctx, w); err != nil {
			return err
		}
		return s.afterBody()
	})
}

func TestBindingInviteConfirmationProducer(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_binding_invite_confirmation_delta.sql")
	require.EqualValues(t, 20261227065800, previous)
	w, seat, _ := personalBootstrapTestRig(t, "active", false, nil, stage)
	r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	w.r, w.ctx = r, r.ctx
	w.ops = operations.NewRepo(r.runtime, "kaname")
	provider := historicalMigrationProvider(t, r, stage)
	var major int
	var sources, private bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int/10000,
		kaname._authority_binding_invite_confirmation_sources_v1(),
		NOT has_table_privilege($1::name,'kaname_reconcile.binding_invite_confirmation_delta'::regclass,'SELECT,INSERT,UPDATE,DELETE')
		AND NOT has_function_privilege($1::name,'kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint)'::regprocedure,'EXECUTE')
		AND NOT has_function_privilege($1::name,'kaname._authority_binding_record_invite_confirmation_v1()'::regprocedure,'EXECUTE')`,
		r.role).Scan(&major, &sources, &private))
	require.Equal(t, 16, major)
	if !sources {
		logInviteConfirmationProducerSources(t, r)
	}
	require.True(t, sources)
	require.True(t, private)

	store := personalBootstrapRegistrationStore(t, r, seat)
	verifier := admissionVerificationStore{kanamepg.NewHumanSessionRepo(r.runtime), store}
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
	register := func(t *testing.T, address string) registration.Output {
		t.Helper()
		out, err := registrar.Execute(r.ctx, registration.Input{
			Email: address, Password: "correct-horse-battery-staple-9",
		})
		require.NoError(t, err)
		require.False(t, out.View.EmailVerified)
		return out
	}
	input := func(t *testing.T, reg registration.Output) humansession.ConfirmVerificationInput {
		t.Helper()
		return humansession.ConfirmVerificationInput{
			Bearer: reg.Bearer, Code: admissionLetter(t, r, reg.View.User.ID, "mail.verification.send"),
		}
	}
	confirm := func(t *testing.T, reg registration.Output) humansession.ConfirmVerificationOutput {
		t.Helper()
		action, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
			RequirePreparedWrite: true, Store: verifier, Pace: admissionPace(),
		})
		require.NoError(t, err)
		out, err := action.Execute(r.ctx, input(t, reg))
		require.NoError(t, err)
		require.True(t, out.View.EmailVerified)
		return out
	}
	beforeOwner := readProjectAccountCreateEpochs(t, r)
	inviter := register(t, "invite-producer-owner@example.invalid")
	require.False(t, inviter.Invited)
	confirm(t, inviter)
	afterOwner := readProjectAccountCreateEpochs(t, r)
	require.Equal(t, beforeOwner.ordinary+1, afterOwner.ordinary)
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname_reconcile.binding_invite_confirmation_delta WHERE keys[1]=$1`,
		inviter.View.User.ID))
	runner, err := kanamepg.NewInviteDecisionRunner(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	invite := userapp.NewInviteUserUseCase(r.repo, w.ops, delegationNativeDoor{r: r}).
		WithInviteDecisions(runner).WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 8, Window: time.Hour}, nil)
	home := inviter.View.User.AccountID
	actor := declarerCtx(r.ctx, string(inviter.View.User.ID))
	type membershipIdentity struct {
		id domain.MembershipID
		// A recreated membership for the same user and account reuses its ID.
		createdAt time.Time
	}
	type inviteState struct {
		userStatus      domain.InviteStatus
		membershipState domain.MembershipState
		emailVerified   bool
		historyRows     int
	}
	pendingState := inviteState{
		userStatus: domain.InviteStatusPending, membershipState: domain.MembershipStatePending,
	}
	activatedWithoutHistory := inviteState{
		userStatus: domain.InviteStatusActive, membershipState: domain.MembershipStateActive,
		emailVerified: true,
	}
	activatedWithHistory := activatedWithoutHistory
	activatedWithHistory.historyRows = 1
	checkInviteState := func(t *testing.T, phase string, user domain.UserID, want inviteState) membershipIdentity {
		t.Helper()
		var membership membershipIdentity
		var got inviteState
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT u.invite_status, m.state,
			COALESCE(isfinite(u.email_verified_at), false),
			(SELECT count(*) FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d WHERE d.keys[1]=u.id),
			m.id, m.created_at
			FROM ONLY kaname.users u
			JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=$2
			WHERE u.id=$1 AND u.account_id=$2`, user, home).Scan(
			&got.userStatus, &got.membershipState, &got.emailVerified, &got.historyRows,
			&membership.id, &membership.createdAt), phase)
		require.Equal(t, want, got, phase)
		t.Logf("%s user_status=%s original_membership_state=%s email_verified=%t history_rows=%d",
			phase, got.userStatus, got.membershipState, got.emailVerified, got.historyRows)
		return membership
	}
	newInvite := func(t *testing.T, label string) (registration.Output, membershipIdentity) {
		t.Helper()
		address := fmt.Sprintf("invite-producer-%s@example.invalid", label)
		op, err := invite.CreateMembership(actor, membershipapp.CreateInput{
			AccountID: home, Email: domain.Email(address),
		})
		require.NoError(t, err)
		require.NotNil(t, op)
		require.Nil(t, awaitDelegatedOperation(t, r.ctx, w.ops, op.ID).Error)
		var user domain.UserID
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.users WHERE account_id=$1 AND email=$2`,
			home, address).Scan(&user))
		membership := checkInviteState(t, "invitation committed", user, pendingState)
		reg := register(t, address)
		require.True(t, reg.Invited)
		require.Equal(t, user, reg.View.User.ID)
		require.Equal(t, domain.InviteStatusPending, reg.View.User.InviteStatus)
		require.Equal(t, home, reg.View.User.AccountID)
		require.Equal(t, membership, checkInviteState(t, "registered invitee", user, pendingState))
		return reg, membership
	}

	t.Run("completed_activation", func(t *testing.T) {
		pending, membership := newInvite(t, "complete")
		before := readProjectAccountCreateEpochs(t, r)
		var homeBefore int64
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=$1`, home).Scan(&homeBefore))
		confirmed := confirm(t, pending)
		require.Equal(t, domain.InviteStatusActive, confirmed.View.User.InviteStatus)
		require.Equal(t, home, confirmed.View.User.AccountID)
		after := readProjectAccountCreateEpochs(t, r)
		require.Equal(t, before.root+2, after.root)
		require.Equal(t, before.ordinary+2, after.ordinary)
		require.Equal(t, before.sum+13, after.sum)
		require.Equal(t, before.count+1, after.count)
		require.Equal(t, membership, checkInviteState(t, "activation committed", pending.View.User.ID, activatedWithHistory))
		var exact bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			d.generation=$3 AND d.previous_revision=$4 AND d.revision=$4+2
			AND d.home_generation=h.generation AND d.home_previous_revision=$5 AND d.home_revision=$5+1 AND h.revision=d.home_revision
			AND d.account_revision=10 AND e.revision=d.account_revision AND e.generation=d.event_xid::text
			AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
			AND d.xmin=u.xmin AND d.xmin=m.xmin AND d.xmin=h.xmin AND d.xmin=e.xmin
			AND d.xmin=a.xmin AND d.xmin=p.xmin AND d.xmin=b.xmin AND d.xmin=pb.xmin
			FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d
			JOIN ONLY kaname.users u ON u.id=d.keys[1] AND u.account_id=$2 AND u.invite_status='ACTIVE' AND isfinite(u.email_verified_at)
			JOIN ONLY kaname.accounts a ON a.id=d.keys[2] AND a.owner_user_id=u.id
			JOIN ONLY kaname.projects p ON p.id=d.keys[3] AND p.account_id=a.id AND p.name='default'
			JOIN ONLY kaname.access_bindings b ON b.id=d.keys[4] AND b.resource_id=a.id AND b.subject_id=u.id AND b.deletion_protection
			JOIN ONLY kaname.access_bindings pb ON pb.id=d.keys[5] AND pb.resource_id=p.id AND pb.subject_id=u.id
			JOIN ONLY kaname.memberships m ON m.id=d.keys[7] AND m.user_id=u.id AND m.account_id=$2 AND m.state='ACTIVE'
			JOIN ONLY kaname.authority_binding_epoch h ON h.scope=d.keys[6] AND h.scope=$2
			JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id
			WHERE u.id=$1`, pending.View.User.ID, home, before.generation, before.root, homeBefore).Scan(&exact))
		require.True(t, exact, "one committed owner receipt covers the exact ROOT interval and both account epochs")
	})

	t.Run("rollback_and_retry", func(t *testing.T) {
		pending, membership := newInvite(t, "rollback")
		before := readProjectAccountCreateEpochs(t, r)
		reached := false
		action, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
			RequirePreparedWrite: true, Pace: admissionPace(),
			Store: inviteConfirmationProducerRollbackStore{verifier, func() error {
				reached = true
				return errors.New("cancel the activation before commit")
			}},
		})
		require.NoError(t, err)
		_, err = action.Execute(r.ctx, input(t, pending))
		require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
		require.True(t, reached)
		require.Equal(t, before, readProjectAccountCreateEpochs(t, r))
		require.Equal(t, membership, checkInviteState(t, "activation rolled back", pending.View.User.ID, pendingState))
		confirm(t, pending)
		require.Equal(t, membership, checkInviteState(t, "retry committed", pending.View.User.ID, activatedWithHistory))
	})

	t.Run("busy_optional_history", func(t *testing.T) {
		pending, membership := newInvite(t, "busy")
		before := readProjectAccountCreateEpochs(t, r)
		holder, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, holder)
		_, err = holder.Exec(r.ctx, `LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN SHARE MODE`)
		require.NoError(t, err)
		out := confirm(t, pending)
		require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
		require.Equal(t, membership, checkInviteState(t, "activation with journal locked", pending.View.User.ID, activatedWithoutHistory))
		after := readProjectAccountCreateEpochs(t, r)
		require.Equal(t, before.root+2, after.root)
		require.Equal(t, before.sum+13, after.sum)
		require.NoError(t, holder.Rollback(r.ctx))

		next, nextMembership := newInvite(t, "table-recovered")
		confirm(t, next)
		require.Equal(t, nextMembership, checkInviteState(t, "activation after journal unlock", next.View.User.ID, activatedWithHistory))
	})

	t.Run("busy_advisory_slot", func(t *testing.T) {
		pending, membership := newInvite(t, "busy-slot")
		before := readProjectAccountCreateEpochs(t, r)

		const application = "invite-confirmation-producer-slot"
		cfg := r.runtime.Config()
		cfg.MaxConns = 1
		cfg.ConnConfig.RuntimeParams["application_name"] = application
		pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		writer := r
		writer.runtime, writer.repo = pool, kanamepg.New(pool, nil)
		slotVerifier := admissionVerificationStore{
			kanamepg.NewHumanSessionRepo(pool), personalBootstrapRegistrationStore(t, writer, seat),
		}

		holder, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, holder)
		var activationXID string
		action, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
			RequirePreparedWrite: true, Pace: admissionPace(),
			Store: inviteConfirmationProducerRollbackStore{slotVerifier, func() error {
				// The body has finished and COMMIT has yet to run the journal trigger.
				// A 32-bit backend XID and the full XID have the same remainder modulo 4096.
				require.Empty(t, activationXID, "a single activation attempt must reach the journal")
				var position int
				require.NoError(t, holder.QueryRow(r.ctx, `SELECT backend_xid::text, mod(backend_xid::text::bigint,4096)::integer
					FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND application_name=$2
						AND state='idle in transaction' AND backend_xid IS NOT NULL`, r.role, application).Scan(&activationXID, &position))
				var locked bool
				require.NoError(t, holder.QueryRow(r.ctx, `SELECT pg_try_advisory_xact_lock(1262569347,$1::integer)`, position).Scan(&locked))
				require.True(t, locked, "must hold the activating transaction's exact journal slot")
				return nil
			}},
		})
		require.NoError(t, err)
		out, err := action.Execute(r.ctx, input(t, pending))
		require.NoError(t, err)
		require.True(t, out.View.EmailVerified)
		require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
		require.Equal(t, home, out.View.User.AccountID)
		var committedXID string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT u.xmin::text FROM ONLY kaname.users u
			JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
			WHERE u.id=$1 AND u.account_id=$2 AND u.invite_status='ACTIVE' AND isfinite(u.email_verified_at)
			  AND m.state='ACTIVE' AND m.xmin=u.xmin`,
			pending.View.User.ID, home).Scan(&committedXID))
		require.Equal(t, activationXID, committedXID, "the committed activation must be the transaction whose slot was blocked")
		require.Equal(t, membership, checkInviteState(t, "activation with journal slot held", pending.View.User.ID, activatedWithoutHistory))
		after := readProjectAccountCreateEpochs(t, r)
		require.Equal(t, before.root+2, after.root)
		require.Equal(t, before.sum+13, after.sum)
		require.Equal(t, before.count+1, after.count)
		require.NoError(t, holder.Rollback(r.ctx))

		next, nextMembership := newInvite(t, "slot-recovered")
		out = confirm(t, next)
		require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
		require.Equal(t, nextMembership, checkInviteState(t, "activation after journal slot release", next.View.User.ID, activatedWithHistory))
	})

	t.Run("pending_mark_without_activation", func(t *testing.T) {
		pending, membership := newInvite(t, "mark")
		before := readProjectAccountCreateEpochs(t, r)
		subject := pending.View.User
		require.NoError(t, store.RunVerificationWrite(r.ctx, subject.ID, humansession.VerificationActivateInvite,
			func(ctx context.Context, writer *kanamepg.RegistrationWriter) error {
				marked, err := writer.MarkEmailVerified(ctx, subject.ID, subject.Email, time.Now().UTC())
				require.NoError(t, err)
				require.True(t, marked)
				return nil
			}))
		after := readProjectAccountCreateEpochs(t, r)
		require.Equal(t, before.root+1, after.root)
		require.Equal(t, before.sum+1, after.sum)
		require.Equal(t, before.count, after.count)
		markedState := pendingState
		markedState.emailVerified = true
		require.Equal(t, membership, checkInviteState(t, "email marked without activation", subject.ID, markedState))
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.accounts WHERE owner_user_id=$1`, subject.ID))
		t.Log("email marked without activation personal_accounts=0")
	})
	t.Run("down_and_up", func(t *testing.T) {
		_, err := provider.Down(t.Context())
		require.NoError(t, err)
		var gone bool
		require.NoError(t, r.admin.QueryRow(t.Context(), `SELECT
		    to_regprocedure('kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)') IS NULL
		    AND to_regprocedure('kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)') IS NOT NULL
		    AND to_regclass('kaname_reconcile.binding_invite_confirmation_delta') IS NULL
		    AND to_regprocedure('kaname._authority_binding_invite_confirmation_reader_ready_v1(boolean)') IS NULL
		    AND to_regprocedure('kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint)') IS NULL
		    AND to_regprocedure('kaname._authority_binding_record_invite_confirmation_v1()') IS NULL
		    AND to_regprocedure('kaname._authority_binding_invite_confirmation_sources_v1()') IS NULL
		    AND to_regprocedure('kaname._authority_binding_invite_confirmation_capture_v1()') IS NULL
		    AND to_regprocedure('kaname._authority_binding_invite_confirmation_stage_v1()') IS NULL
		    AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.authority_binding_epoch'::regclass AND tgname='binding_invite_confirmation_delta')
		    AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.users'::regclass AND tgname='binding_epoch_invite_capture')`).Scan(&gone))
		require.True(t, gone)
		t.Log("migration down v3_available=true v4_objects_present=false")
		_, err = provider.UpTo(t.Context(), stage.version)
		require.NoError(t, err)
		var restored bool
		require.NoError(t, r.admin.QueryRow(t.Context(), `SELECT kaname._authority_binding_invite_confirmation_reader_ready_v1(false)
		    AND kaname._authority_binding_invite_confirmation_sources_v1()
		    AND to_regprocedure('kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)') IS NOT NULL
		    AND NOT EXISTS(SELECT FROM ONLY kaname_reconcile.binding_invite_confirmation_delta)`).Scan(&restored))
		require.True(t, restored)
		t.Log("migration up reader_ready=true sources_ready=true history_rows=0")
	})
}

func logInviteConfirmationProducerSources(t *testing.T, r protocolRig) {
	t.Helper()
	var functions, triggers, indexes []byte
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH expected_functions(signature) AS (
		VALUES ('kaname.authority_binding_epoch_changed()'),('kaname._authority_binding_root_update_v1()'),
			('kaname.authority_binding_epoch_scope(text,jsonb)'),('kaname.authority_protocol_row_account(text,jsonb)'),
			('kaname.membership_mirror_from_user()'),('kaname._authority_personal_bootstrap_deferred_v1()')
	), expected_indexes(name) AS (
		VALUES ('relation_fact_by_subject'),('binding_account_create_pointer_subject'),('binding_account_create_mirror_parent'),
			('resource_mirror_parent_project_idx'),('resource_parent_edge_by_parent')
	)
	SELECT (SELECT jsonb_agg(jsonb_build_object(
			'function',e.signature,'owner_matches',p.proowner=current_user::regrole,'definer',p.prosecdef,
			'kind',p.prokind,'path_matches',p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'],
			'sha256',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')) ORDER BY e.signature)
		FROM expected_functions e LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)),
		(SELECT jsonb_agg(jsonb_build_object(
			'table',c.relname,'name',t.tgname,'enabled',t.tgenabled,'type',t.tgtype,'attributes',t.tgattr::text,
			'constraint',t.tgconstraint<>0,'internal',t.tgisinternal,'deferred',t.tginitdeferred,
			'old_table',t.tgoldtable,'new_table',t.tgnewtable,'definition',pg_get_triggerdef(t.oid))
			ORDER BY c.relname,t.tgname)
		FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
		WHERE ((t.tgrelid='kaname.users'::regclass AND t.tgtype=16)
			OR (t.tgrelid IN ('kaname.users'::regclass,'kaname.memberships'::regclass)
				AND t.tgname IN ('binding_epoch_update','membership_mirrors_user_row'))
			OR (t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_ordinary_root_update'))),
		(SELECT jsonb_agg(jsonb_build_object(
			'index',e.name,'definition',pg_get_indexdef(i.indexrelid),'valid',i.indisvalid,'ready',i.indisready,'live',i.indislive,
			'columns',ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
				JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum AND NOT a.attisdropped
				JOIN pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
				JOIN pg_class c ON c.oid=i.indexrelid
				WHERE a.attcollation=i.indcollation[k.n::integer-1]
					AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid ORDER BY k.n))
			ORDER BY e.name)
		FROM expected_indexes e LEFT JOIN pg_class c ON c.relnamespace='kaname'::regnamespace AND c.relname=e.name
		LEFT JOIN pg_index i ON i.indexrelid=c.oid)`).Scan(&functions, &triggers, &indexes))
	t.Logf("invite producer functions %s", functions)
	t.Logf("invite producer triggers %s", triggers)
	t.Logf("invite producer indexes %s", indexes)
}
