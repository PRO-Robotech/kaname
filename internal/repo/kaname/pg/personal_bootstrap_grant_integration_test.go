// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Registration hides store errors from guests. Keep the exact native error
// for the assertion, and let the same store execute the complete transaction.
type personalBootstrapRegistrationObserver struct {
	regStore
	err error
}

func (s *personalBootstrapRegistrationObserver) RunRegistrationWrite(ctx context.Context, body func(context.Context, registration.Writer) error) error {
	s.err = s.regStore.RunRegistrationWrite(ctx, body)
	return s.err
}

func TestEnrolledPersonalBootstrapGrantThroughRegistration(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				deny bool
			}{{name: "own-bootstrap"}, {name: "third-party-account-reader", deny: true}} {
				t.Run(tc.name, func(t *testing.T) {
					w, seat, _ := personalBootstrapTestRig(t, phase, tc.deny, nil)
					r := w.r
					store := personalBootstrapRegistrationStore(t, r, seat)
					observed := &personalBootstrapRegistrationObserver{regStore: regStore{inner: store}}
					registrar, _, _ := admissionRegistrar(t, r, observed)
					input := registration.Input{
						Email: "guest-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
					}
					before := personalBootstrapSnapshot(t, w)
					out, err := registrar.Execute(r.ctx, input)
					if tc.deny {
						require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
						require.ErrorIs(t, observed.err, iamerr.ErrPermissionDenied)
						require.Empty(t, out.View.User.ID)
						require.Equal(t, before, personalBootstrapSnapshot(t, w))
						return
					}
					require.NoError(t, observed.err)
					require.NoError(t, err)
					require.False(t, out.Invited)
					require.False(t, out.View.EmailVerified)
					requirePersonalBootstrapRegistration(t, w, out)

					registered := personalBootstrapSnapshot(t, w)
					repeated, err := registrar.Execute(r.ctx, input)
					require.ErrorIs(t, err, registration.ErrRefused)
					require.ErrorIs(t, observed.err, iamerr.ErrAlreadyExists)
					require.Equal(t, registration.Output{}, repeated)
					require.Equal(t, registered, personalBootstrapSnapshot(t, w))
				})
			}
		})
	}
}

func TestEnrolledPersonalBootstrapRejectsCatalogViewerDrift(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		arg       any
	}{
		{
			name: "changed-lifetime",
			sql:  `UPDATE kaname.access_bindings SET expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`,
			arg:  "acbc5d32d66fc8dc4952",
		},
		{
			name: "unrelated-class-fact",
			sql: `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject,source_version)
			      VALUES ('cluster',$1,'viewer','system_class:anonymous',clock_timestamp())`,
			arg: domain.ClusterSingletonID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, seat, _ := personalBootstrapTestRig(t, "prepared", false, nil)
			r := w.r
			require.True(t, factExists(t, r.ctx, r.admin, "cluster", domain.ClusterSingletonID, "viewer", domain.SpeakerAuthenticated))
			tag, err := r.admin.Exec(r.ctx, tc.sql, tc.arg)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())

			store := personalBootstrapRegistrationStore(t, r, seat)
			observed := &personalBootstrapRegistrationObserver{regStore: regStore{inner: store}}
			registrar, _, _ := admissionRegistrar(t, r, observed)
			before := personalBootstrapSnapshot(t, w)
			out, err := registrar.Execute(r.ctx, registration.Input{
				Email: "guest-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
			})
			require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
			require.ErrorIs(t, observed.err, kaname.ErrSourceUnconfirmed)
			require.Empty(t, out.View.User.ID)
			require.Equal(t, before, personalBootstrapSnapshot(t, w))
		})
	}
}

type personalBootstrapVerificationObserver struct {
	admissionVerificationStore
	err error
}

func (s *personalBootstrapVerificationObserver) RunVerificationWrite(ctx context.Context, id domain.UserID, purpose humansession.VerificationWritePurpose, body func(context.Context, humansession.VerificationWriter) error) error {
	s.err = s.admissionVerificationStore.RunVerificationWrite(ctx, id, purpose, body)
	return s.err
}

type personalBootstrapRecoveryObserver struct {
	*kanamepg.RecoveryCompletionStore
	target    domain.UserID
	calls     int
	callbacks int
	err       error
}

func (s *personalBootstrapRecoveryObserver) RunRecoveryCompletionWrite(ctx context.Context, id domain.UserID, body func(context.Context, humansession.RecoveryCompletionWriter) error) error {
	s.target = id
	s.calls++
	s.err = s.RecoveryCompletionStore.RunRecoveryCompletionWrite(ctx, id, func(ctx context.Context, w humansession.RecoveryCompletionWriter) error {
		s.callbacks++
		return body(ctx, w)
	})
	return s.err
}

func TestEnrolledPersonalBootstrapRecoveryRefusesUnregisteredAddress(t *testing.T) {
	w, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := w.r
	participant := personalBootstrapAdmission(t, r, seat)
	registrationStore := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	_, hasher, rule := admissionRegistrar(t, r, regStore{inner: registrationStore})
	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
	require.NoError(t, err)
	observed := &personalBootstrapRecoveryObserver{RecoveryCompletionStore: recovery.WithHumanAdmissionParticipant(participant)}

	at := time.Now().UTC().Truncate(time.Second)
	now := func() time.Time { return at }
	limits := humansession.Limits{AddressAttempts: 1, AddressWindow: time.Hour, SourceAttempts: 2, SourceWindow: time.Hour}
	complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
		RequirePreparedWrite: true, Store: sessions, Completion: observed, Hasher: hasher, Rule: rule,
		Limits: limits, TTL: 24 * time.Hour, Now: now, CutoffClock: momentclock.Func(now),
	})
	require.NoError(t, err)
	input := humansession.CompleteRecoveryInput{
		Email: "unregistered-recovery@example.invalid", Source: "203.0.113.82",
		Code: "AAAAA-AAAAA", NewPassword: "different-correct-horse-battery-7",
	}
	_, found, err := sessions.RecoveryTarget(r.ctx, domain.Email(input.Email))
	require.NoError(t, err)
	require.False(t, found)
	requireAttempts := func(want int) {
		t.Helper()
		address, err := sessions.CountFailures(r.ctx, humansession.FailureByAddress, humansession.AddressKey(input.Email), at.Add(-limits.AddressWindow))
		require.NoError(t, err)
		source, err := sessions.CountFailures(r.ctx, humansession.FailureBySource, input.Source, at.Add(-limits.SourceWindow))
		require.NoError(t, err)
		require.Equal(t, want, address, "address attempts")
		require.Equal(t, want, source, "source attempts")
	}
	countIssuerCalls := func() int {
		t.Helper()
		return sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.authority_personal_bootstrap_ticket
			WHERE branch='recovery' AND user_id='usr-recovery-no-row-'`)
	}
	requireAttempts(0)
	require.Zero(t, countIssuerCalls())
	before := personalBootstrapSnapshot(t, w)

	out, err := complete.Execute(r.ctx, input)
	require.ErrorIs(t, err, humansession.ErrAccessNotRestored)
	require.True(t, out.Bearer.IsZero())
	require.Empty(t, observed.target)
	require.Equal(t, 1, observed.callbacks, "the enrolled writer reached the refusal decision")
	require.Error(t, observed.err, "the refusal rolled back the recovery transaction")
	requireAttempts(1)
	require.Equal(t, 1, countIssuerCalls(), "the absent target goes through the enrolled executor once")

	out, err = complete.Execute(r.ctx, input)
	var limited *humansession.TooManyAttemptsError
	require.ErrorAs(t, err, &limited)
	require.Equal(t, humansession.FailureByAddress, limited.Scope)
	require.Equal(t, limits.AddressWindow, limited.RetryAfter)
	require.True(t, out.Bearer.IsZero())
	require.Equal(t, 1, observed.calls, "the rate limit precedes opening the recovery writer")
	requireAttempts(1)
	require.Equal(t, 1, countIssuerCalls(), "the limit does not open another prepared attempt")
	require.True(t, before == personalBootstrapSnapshot(t, w), "the refusal and rate limit preserve bootstrap and recovery state")
}

func TestEnrolledPersonalBootstrapGrantThroughInviteActivation(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			for _, scenario := range []struct {
				name                  string
				serviceInvitation     bool
				unmaterializedAdmin   bool
				accountReader         bool
				ownerBinding          bool
				changedHolder         bool
				materializePriorOwner bool
				builtinAdmin          bool
				rejectedProject       bool
			}{
				{name: "own-bootstrap"},
				{name: "service-issued-invite", serviceInvitation: true},
				{name: "service-issued-invite-unmaterialized-admin", serviceInvitation: true, unmaterializedAdmin: true},
				{name: "third-party-account-reader", accountReader: true},
				{name: "held-previous-account-owner-binding", ownerBinding: true},
				{name: "materialized-previous-account-owner", ownerBinding: true, materializePriorOwner: true},
				{name: "materialized-previous-account-owner-and-builtin-admin", ownerBinding: true, materializePriorOwner: true, builtinAdmin: true},
				{name: "changed-previous-account-owner-holder", ownerBinding: true, changedHolder: true},
				{name: "rejected-project", ownerBinding: true, rejectedProject: true},
				{name: "rejected-project-with-owner-and-admin", ownerBinding: true, materializePriorOwner: true, builtinAdmin: true, rejectedProject: true},
			} {
				if (scenario.builtinAdmin || scenario.rejectedProject) && phase != "active" {
					continue
				}
				t.Run(scenario.name, func(t *testing.T) {
					pending := make(map[string]domain.User)
					origins := make(map[string]string)
					var serviceActor domain.Subject
					var adminBinding domain.AccessBindingID
					var adminHolder, addedAdmin domain.Subject
					var priorAccount, priorOwner, otherHolder string
					var builtinAdmin string
					var builtinAdminBinding domain.AccessBindingID
					var priorBinding domain.AccessBindingID
					w, seat, _ := personalBootstrapTestRig(t, phase, scenario.accountReader, func(r protocolRig, repo *kanamepg.Repository) {
						account, inviter := r.a, bindingPublicOwner(t, r)
						if scenario.serviceInvitation {
							fixture := inviteDecisionFixture{r: r, actor: inviter}
							adminBinding = grantInviteAccountAdmin(t, fixture)
							serviceActor = seedServiceInviteOriginActor(t, r, bindingRow(t, r, adminBinding).RoleID)
							fixture.actor = string(serviceActor.ID)
							seedInviteAccountHierarchy(t, fixture)
							if scenario.unmaterializedAdmin {
								adminHolder = domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(inviter)}
								addedAdmin = domain.Subject{
									Type: domain.SubjectTypeServiceAccount,
									ID:   domain.SubjectID(seedSAID(t, r.ctx, r.admin, r.a, "pending-admin-recipient")),
								}
								// A second declared recipient awaits reconciliation. The issuer
								// has its own already reconciled binding for the same role.
								writer, err := repo.Writer(r.ctx)
								require.NoError(t, err)
								defer policyFixtureRollback(writer)
								require.NoError(t, writer.AccessBindingsW().InsertSubjects(r.ctx, adminBinding, []domain.Subject{adminHolder, addedAdmin}))
								require.NoError(t, writer.Commit(r.ctx))
							}
							return
						}
						if scenario.ownerBinding {
							previous, binding := sevenCRUDSeedAccount(t, r, "personal-inviter")
							account, inviter = string(previous.ID), string(previous.OwnerUserID)
							priorAccount, priorOwner, priorBinding = account, inviter, binding
							if scenario.builtinAdmin {
								builtinAdmin = seedMemberUser(t, r.ctx, r.admin, account, "personal-prior-admin")
								_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, builtinAdmin)
								require.NoError(t, err)
								return
							}
							if scenario.changedHolder {
								otherHolder = seedMemberUser(t, r.ctx, r.admin, r.b, "personal-owner-additional-holder")
								_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, otherHolder)
								require.NoError(t, err)
								require.NoError(t, insertABSubjectRaw(r.ctx, r.admin, string(priorBinding), "user", otherHolder, 1))
							}
						}
						seed, err := repo.Writer(r.ctx)
						require.NoError(t, err)
						defer policyFixtureRollback(seed)
						for _, lane := range []string{"verification", "recovery"} {
							user, _, err := seed.UsersW().InsertPending(r.ctx, domain.User{
								ID:           domain.UserID(ids.NewID(domain.PrefixUser)),
								AccountID:    domain.AccountID(account),
								Email:        domain.Email("bootstrap-" + lane + "@example.invalid"),
								InviteStatus: domain.InviteStatusPending,
								InvitedBy:    domain.UserID(inviter),
							}, time.Now().Add(time.Hour))
							require.NoError(t, err)
							if scenario.ownerBinding {
								require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{
									User: "account:" + account, Relation: "account", Object: "iam_user:" + string(user.ID),
								}}))
							}
							pending[lane] = user
						}
						require.NoError(t, seed.Commit(r.ctx))
					})
					r := w.r
					if scenario.builtinAdmin {
						actor := declarerCtx(r.ctx, priorOwner)
						ops := operations.NewRepo(r.runtime, "kaname")
						writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
						require.NoError(t, err)
						create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(writers)
						op, err := create.Execute(actor, domain.AccessBinding{
							RoleID: domain.ClusterAdminRoleID, Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: priorAccount,
							Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(builtinAdmin)}},
							Target:   domain.AccessTarget{AllInScope: true},
						})
						require.NoError(t, err)
						require.Nil(t, awaitDelegatedOperation(t, r.ctx, ops, op.ID).Error)
						require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.access_bindings
							WHERE resource_type='account' AND resource_id=$1 AND role_id=$2 AND subject_type='user'
							AND subject_id=$3 AND status='ACTIVE' AND grant_capability_version=1`,
							priorAccount, domain.ClusterAdminRoleID, builtinAdmin).Scan(&builtinAdminBinding))
						require.NoError(t, bindingStageEngine(t, r, nil).ReconcileBindingForward(r.ctx, builtinAdminBinding))
						require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_target_members
							WHERE binding_id=$1 AND rule_fp='scope_self' AND object_type='iam.account' AND object_id=$2
							AND verification_status=$3`, builtinAdminBinding, priorAccount, domain.VerificationActive))
						require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, builtinAdminBinding, "user:"+builtinAdmin, "admin", "account:"+priorAccount))
						sevenCRUDFact(t, w, "user:"+builtinAdmin, "admin", "account:"+priorAccount, true)

						runner, err := kanamepg.NewInviteDecisionRunner(r.ctx, r.repo, r.bundle)
						require.NoError(t, err)
						invite := userapp.NewInviteUserUseCase(r.repo, ops, delegationNativeDoor{r: r}).
							WithInviteDecisions(runner).WithInviteTTL(time.Hour).
							WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil)
						for _, lane := range []string{"verification", "recovery"} {
							email := domain.Email("bootstrap-admin-" + lane + "@example.invalid")
							op, err := invite.CreateMembership(actor, membershipapp.CreateInput{AccountID: domain.AccountID(priorAccount), Email: email})
							require.NoError(t, err)
							require.Nil(t, awaitDelegatedOperation(t, r.ctx, ops, op.ID).Error)
							user := domain.User{AccountID: domain.AccountID(priorAccount), Email: email}
							require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.users
								WHERE account_id=$1 AND email=$2 AND invite_status='PENDING' AND invited_by=$3`,
								user.AccountID, user.Email, priorOwner).Scan(&user.ID))
							pending[lane] = user
						}
					}
					if scenario.serviceInvitation {
						uc, ops := serviceInviteOriginUseCase(t, r, seat)
						ctx := serviceInviteActorContext(r.ctx, serviceActor)
						for _, lane := range []string{"verification", "recovery"} {
							email := domain.Email("bootstrap-service-" + lane + "@example.invalid")
							op, err := uc.CreateMembership(ctx, membershipapp.CreateInput{AccountID: domain.AccountID(r.a), Email: email})
							require.NoError(t, err)
							require.NotNil(t, op)
							done := awaitDelegatedOperation(t, r.ctx, ops, op.ID)
							require.Nil(t, done.Error)
							var user domain.User
							require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id,account_id,email
 FROM ONLY kaname.users WHERE email=$1 AND invite_status='PENDING' AND invited_by IS NULL`,
								email).Scan(&user.ID, &user.AccountID, &user.Email))
							pending[lane] = user
							origins[lane] = serviceInviteOriginRow(t, r, user.ID, serviceActor)
						}
					}
					participant := personalBootstrapAdmission(t, r, seat)
					registrationStore := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
					registrar, hasher, rule := admissionRegistrar(t, r, regStore{inner: registrationStore})
					var foreignProject domain.AccessBindingID
					if scenario.rejectedProject {
						// A completed project sweep can observe a pending invitation
						// before the recipient confirms the letter or recovers access.
						foreign, err := registrar.Execute(r.ctx, registration.Input{
							Email: "foreign-project@example.invalid", Password: "correct-horse-battery-staple-9",
						})
						require.NoError(t, err)
						require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.access_bindings
							WHERE subject_id=$1 AND resource_type='project' AND status='ACTIVE'`, foreign.View.User.ID).Scan(&foreignProject))
						require.NoError(t, bindingStageEngine(t, r, nil).ConvergeBinding(r.ctx, foreignProject))
					}
					sessions := kanamepg.NewHumanSessionRepo(r.runtime)
					plans, err := authzmodel.New(r.bundle.ModelSource())
					require.NoError(t, err)
					door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
					deny := scenario.accountReader || scenario.changedHolder || scenario.unmaterializedAdmin
					for _, lane := range []string{"verification", "recovery"} {
						t.Run(lane, func(t *testing.T) {
							user := pending[lane]
							if scenario.unmaterializedAdmin {
								oldAccount := "account:" + string(user.AccountID)
								subject := domain.FGASubjectRef(string(addedAdmin.Type), string(addedAdmin.ID))
								holder := domain.FGASubjectRef(string(adminHolder.Type), string(adminHolder.ID))
								require.Contains(t, bindingRow(t, r, adminBinding).Subjects, addedAdmin)
								sevenCRUDFact(t, w, oldAccount, "account", "iam_user:"+string(user.ID), true)
								require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, adminBinding, holder, "admin", oldAccount))
								require.True(t, factExists(t, r.ctx, r.runtime, "account", string(user.AccountID), "admin", holder))
								requireNoAddedAdmin := func() {
									require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, adminBinding, subject, "admin", oldAccount))
									require.False(t, factExists(t, r.ctx, r.runtime, "account", string(user.AccountID), "admin", subject))
									allowed, err := door.Check(r.ctx, subject, "v_get", "iam_user:"+string(user.ID))
									require.NoError(t, err)
									require.False(t, allowed, "the added recipient cannot read the pending invitee")
								}
								requireNoAddedAdmin()
								defer requireNoAddedAdmin()
							}
							if scenario.ownerBinding {
								previous := "account:" + string(user.AccountID)
								object := "iam_user:" + string(user.ID)
								require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, priorBinding, "user:"+priorOwner, "owner", previous))
								sevenCRUDFact(t, w, previous, "account", object, true)
								if scenario.materializePriorOwner {
									require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.memberships
										WHERE user_id=$1 AND account_id=$2 AND state='PENDING'`, user.ID, user.AccountID))
									require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, priorBinding, "user:"+priorOwner, "v_get", object))
									resource, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
									require.NoError(t, err)
									objects, err := resource.NewObjectReconciler(slog.Default())
									require.NoError(t, err)
									require.NoError(t, objects.ReconcileObjectForwardNoStale(r.ctx, "iam.user", string(user.ID)))
									require.Positive(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_target_members
									WHERE binding_id=$1 AND object_type='iam.user' AND object_id=$2 AND verification_status=$3`, priorBinding, user.ID, domain.VerificationActive))
									require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, priorBinding, "user:"+priorOwner, "v_get", object))
								}
								held, err := door.Check(r.ctx, "user:"+priorOwner, "v_get", object)
								require.NoError(t, err)
								require.True(t, held, "the previous account owner already reads this pending user")
								if scenario.changedHolder {
									b := bindingRow(t, r, priorBinding)
									require.Contains(t, b.Subjects, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(otherHolder)})
									require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, priorBinding, "user:"+otherHolder, "owner", previous))
								}
							}
							if scenario.builtinAdmin {
								object := "iam_user:" + string(user.ID)
								require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, builtinAdminBinding, "user:"+builtinAdmin, "v_get", object))
								allowed, err := door.Check(r.ctx, "user:"+builtinAdmin, "v_get", object)
								require.NoError(t, err)
								require.True(t, allowed, "the existing administrator already reads the pending invitee")
							}
							started, err := registrar.Execute(r.ctx, registration.Input{
								Email: string(user.Email), Password: "correct-horse-battery-staple-9",
							})
							require.NoError(t, err)
							require.True(t, started.Invited)
							require.False(t, started.View.EmailVerified)
							require.Equal(t, user.ID, started.View.User.ID)
							require.Equal(t, domain.InviteStatusPending, started.View.User.InviteStatus)
							require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts WHERE owner_user_id=$1`, user.ID))

							if scenario.rejectedProject {
								requireRejectedInviteMember(t, r, foreignProject, user.ID)
							}
							switch lane {
							case "verification":
								verifyStore := &personalBootstrapVerificationObserver{admissionVerificationStore: admissionVerificationStore{sessions, registrationStore}}
								verify, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
									RequirePreparedWrite: true, Store: verifyStore, Pace: admissionPace(),
								})
								require.NoError(t, err)
								code := admissionLetter(t, r, user.ID, "mail.verification.send")
								before := personalBootstrapSnapshot(t, w)
								out, err := verify.Execute(r.ctx, humansession.ConfirmVerificationInput{Bearer: started.Bearer, Code: code})
								if deny {
									require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
									require.ErrorIs(t, verifyStore.err, iamerr.ErrPermissionDenied)
									if scenario.unmaterializedAdmin {
										require.ErrorContains(t, verifyStore.err, "confirm standing role binding effects")
										require.Equal(t, origins[lane], serviceInviteOriginRow(t, r, user.ID, serviceActor))
									}
									require.Equal(t, before, personalBootstrapSnapshot(t, w))
									return
								}
								require.NoError(t, verifyStore.err)
								require.NoError(t, err)
								require.True(t, out.View.EmailVerified)
								require.Equal(t, user.ID, out.View.User.ID)
							case "recovery":
								request, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
									Store: sessions, CodeTTL: 30 * time.Minute, Dispatcher: humansession.SyncDispatcher{},
									Sources: sessions, SourcePace: humansession.SourcePace{Limit: 10000, Window: time.Hour},
									MailLimit: outboxtypes.InviteMailRateLimit{MaxPerWindow: 20, Window: time.Hour},
								})
								require.NoError(t, err)
								require.NoError(t, request.Execute(r.ctx, humansession.RequestRecoveryInput{Email: string(user.Email)}))
								recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
								require.NoError(t, err)
								recoveryStore := &personalBootstrapRecoveryObserver{RecoveryCompletionStore: recovery.WithHumanAdmissionParticipant(participant)}
								complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
									RequirePreparedWrite: true, Store: sessions, Completion: recoveryStore, Hasher: hasher, Rule: rule,
									Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
									TTL:    24 * time.Hour, CutoffClock: momentclock.Func(time.Now),
								})
								require.NoError(t, err)
								code := admissionLetter(t, r, user.ID, "mail.recovery.send")
								before := personalBootstrapSnapshot(t, w)
								out, err := complete.Execute(r.ctx, humansession.CompleteRecoveryInput{
									Email: string(user.Email), Code: code, NewPassword: "different-correct-horse-battery-7",
								})
								if deny {
									require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
									require.ErrorIs(t, recoveryStore.err, iamerr.ErrPermissionDenied)
									if scenario.unmaterializedAdmin {
										require.ErrorContains(t, recoveryStore.err, "confirm standing role binding effects")
										require.Equal(t, origins[lane], serviceInviteOriginRow(t, r, user.ID, serviceActor))
									}
									require.Equal(t, before, personalBootstrapSnapshot(t, w))
									return
								}
								require.NoError(t, recoveryStore.err)
								require.NoError(t, err)
								require.True(t, out.View.EmailVerified)
								require.Equal(t, user.ID, out.View.User.ID)
							}
							require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.users
								WHERE id=$1 AND account_id=$2 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL`, user.ID, user.AccountID))
							if scenario.serviceInvitation {
								require.Equal(t, origins[lane], serviceInviteOriginRow(t, r, user.ID, serviceActor))
							}
							var account string
							require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, user.ID).Scan(&account))
							require.NotEqual(t, string(user.AccountID), account)
							requirePersonalBootstrapGraph(t, w, string(user.ID), account)
							if scenario.rejectedProject {
								requireRejectedInviteMember(t, r, foreignProject, user.ID)
							}
							if scenario.materializePriorOwner {
								require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.memberships
									WHERE user_id=$1 AND account_id=$2 AND state='ACTIVE'`, user.ID, user.AccountID))
								object := "iam_user:" + string(user.ID)
								require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, priorBinding, "user:"+priorOwner, "v_get", object))
								allowed, err := door.Check(r.ctx, "user:"+priorOwner, "v_get", object)
								require.NoError(t, err)
								require.True(t, allowed, "the previous account owner still reads its member")
							}
							if scenario.ownerBinding {
								allowed, err := door.Check(r.ctx, "user:"+priorOwner, "v_get", "account:"+account)
								require.NoError(t, err)
								require.False(t, allowed, "the previous owner cannot read the new personal account")
							}
							if scenario.builtinAdmin {
								admin := "user:" + builtinAdmin
								object := "iam_user:" + string(user.ID)
								require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, builtinAdminBinding, admin, "v_get", object))
								allowed, err := door.Check(r.ctx, admin, "v_get", object)
								require.NoError(t, err)
								require.True(t, allowed, "the existing administrator still reads the activated member")
								allowed, err = door.Check(r.ctx, admin, "v_get", "account:"+account)
								require.NoError(t, err)
								require.False(t, allowed, "the existing administrator cannot read the new personal account")
							}
						})
					}
				})
			}
		})
	}
}

func requireRejectedInviteMember(t *testing.T, r protocolRig, binding domain.AccessBindingID, user domain.UserID) {
	t.Helper()
	status, found := memberStatusOn(t, r.ctx, r.runtime, binding, "iam.user", string(user))
	require.True(t, found)
	require.Equal(t, string(domain.VerificationRejected), status)
	require.Zero(t, ledgerRowsOn(t, r.ctx, r.runtime, binding, "iam_user:"+string(user)))
}

func personalBootstrapTestRig(t *testing.T, phase string, carrier bool, prepare func(protocolRig, *kanamepg.Repository), stage ...migrationStage) (sevenCRUDPublicWorld, *kanamepg.Repository, *pgxpool.Pool) {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t, stage...)
	// Personal bootstrap consumes both persisted built-in role projections.
	// Run the same selector and verb producers as service startup.
	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(r.bundle.CanonicalCatalog(), &halves))
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(r.ctx, r.admin, facts))
	census, err := seed.ReseedSystemRoleVerbs(r.ctx, owner, r.admin, facts, nil)
	require.NoError(t, err)
	require.True(t, census.Completed)
	require.Positive(t, census.Reseeded)

	var reader domain.AccessBindingID
	var witness domain.Account
	var holder string
	if carrier {
		holder = seedMemberUser(t, r.ctx, r.admin, r.b, "personal-bootstrap-reader")
		_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, holder)
		require.NoError(t, err)
		witness, _ = sevenCRUDSeedAccount(t, r, "personal-bootstrap-control")
		reader = scopedGroupLifecycleBinding(t, r,
			domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, holder, "personal_bootstrap_reader",
			domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	}
	if prepare != nil {
		prepare(r, owner)
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	// Fresh, verification and recovery all run with the Project.Create guard active.
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	if phase == "active" {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	}
	var currentPhase string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT phase FROM kaname.authority_semantic_identity WHERE singleton`).Scan(&currentPhase))
	require.Equal(t, phase, currentPhase)
	command, err := kanamepg.NewStagedAccountCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.NotNil(t, command, "the public Account.Create backstop is enrolled")

	w := sevenCRUDPublicWorld{r: r, ctx: r.ctx}
	if carrier {
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*)
			FROM kaname.access_bindings b JOIN kaname.role_rule_selectors s ON s.role_id=b.role_id
			WHERE b.id=$1 AND b.status='ACTIVE' AND b.resource_type='cluster'
			AND b.resource_id=$2 AND s.arm='anchor' AND s.object_types @> ARRAY['iam.account']::text[]`,
			reader, domain.ClusterSingletonID))
		// The exact selector grants get on another empty-label
		// account, so it also matches the unborn personal account.
		require.NoError(t, bindingStageEngine(t, r, nil).ReconcileBinding(r.ctx, reader))
		object := "account:" + string(witness.ID)
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, reader, "user:"+holder, "v_get", object))
		plans, err := authzmodel.New(r.bundle.ModelSource())
		require.NoError(t, err)
		door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
		allowed, err := door.Check(r.ctx, "user:"+holder, "v_get", object)
		require.NoError(t, err)
		require.True(t, allowed, "enrolled reader must have the witness account's read permission")
	}
	return w, seat, seatPool
}

func personalBootstrapRegistrationStore(t *testing.T, r protocolRig, seat *kanamepg.Repository) *kanamepg.RegistrationStore {
	t.Helper()
	return kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(personalBootstrapAdmission(t, r, seat))
}

func personalBootstrapAdmission(t *testing.T, r protocolRig, seat *kanamepg.Repository) *kanamepg.HumanAdmissionParticipant {
	t.Helper()
	participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	participant, err = participant.WithPersonalBootstrapExecutor(r.ctx, seat)
	require.NoError(t, err)
	return participant
}

func requirePersonalBootstrapRegistration(t *testing.T, w sevenCRUDPublicWorld, out registration.Output) {
	t.Helper()
	user := string(out.View.User.ID)
	account := string(out.View.User.AccountID)
	require.NotEmpty(t, user)
	require.NotEmpty(t, out.View.Session.ID)

	requirePersonalBootstrapGraph(t, w, user, account)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.user_login_methods WHERE user_id=$1 AND kind='password'`, user))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.human_sessions WHERE id=$1 AND user_id=$2`, out.View.Session.ID, user))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.email_verification_codes WHERE user_id=$1 AND consumed_at IS NULL`, user))
	admissionLetter(t, w.r, out.View.User.ID, "mail.verification.send")
}

func requirePersonalBootstrapGraph(t *testing.T, w sevenCRUDPublicWorld, user, account string) {
	t.Helper()
	require.True(t, ids.IsValid(account, domain.PrefixAccount))

	var name, project string
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT name FROM kaname.accounts
		WHERE id=$1 AND owner_user_id=$2 AND labels='{}'::jsonb`, account, user).Scan(&name))
	require.True(t, domain.IsPersonalAccountName(domain.AccountName(name)))
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT id FROM kaname.projects
		WHERE account_id=$1 AND name='default' AND labels='{}'::jsonb`, account).Scan(&project))
	require.True(t, ids.IsValid(project, domain.PrefixProject))

	for _, b := range []struct {
		kind, id, role, relation string
		protected                bool
	}{
		{"account", account, domain.OwnerRoleID, "owner", true},
		{"project", project, domain.ClusterAdminRoleID, "admin", false},
	} {
		var binding domain.AccessBindingID
		require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT b.id FROM kaname.access_bindings b
			JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
			WHERE b.resource_type=$1 AND b.resource_id=$2 AND b.role_id=$3
			AND b.deletion_protection=$4 AND b.status='ACTIVE' AND b.target='{"allInScope":true}'::jsonb
			AND b.subject_type='user' AND b.subject_id=$5 AND s.subject_type='user' AND s.subject_id=$5`,
			b.kind, b.id, b.role, b.protected, user).Scan(&binding))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_subjects WHERE binding_id=$1`, binding))
		require.Equal(t, 2, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, binding))
		object := b.kind + ":" + b.id
		require.True(t, ledgerHasTuple(t, w.ctx, w.r.runtime, binding, "user:"+user, b.relation, object))
		sevenCRUDFact(t, w, "user:"+user, b.relation, object, true)
		sevenCRUDFact(t, w, object, b.kind, "iam_access_binding:"+string(binding), true)
	}
	sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "account:"+account, true)
	sevenCRUDFact(t, w, "account:"+account, "account", "project:"+project, true)
	sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "project:"+project, true)
	sevenCRUDFact(t, w, "user:"+user, "subject", "iam_user:"+user, true)
}

func personalBootstrapSnapshot(t *testing.T, w sevenCRUDPublicWorld) struct {
	accounts [2]string
	human    string
} {
	t.Helper()
	var human string
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT md5(jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.issued_user_ids t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.human_sessions t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.human_first_authentications t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.user_login_methods t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.email_verification_codes t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.recovery_codes t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.recovery_completions t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.invite_mail_outbox t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.invite_mail_windows t))::text)`).Scan(&human))
	return struct {
		accounts [2]string
		human    string
	}{accounts: accountCreationGrantSnapshot(t, w), human: human}
}
