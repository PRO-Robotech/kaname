// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	person "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Конструктор связывает ровно один runtime repo с immutable bundle. Режим
// prepared/strict не кэшируется и не задаётся вызывающим; activation здесь нет.
type InviteDecisions struct {
	policy              *GrantPolicyWriters
	serviceOriginIssuer *Repository
}

func NewInviteDecisionRunner(ctx context.Context, repo *Repository, bundle *granteffect.Bundle) (*InviteDecisions, error) {
	p, err := NewGrantPolicyWriters(ctx, repo, bundle)
	if err != nil {
		return nil, err
	}
	return &InviteDecisions{policy: p}, nil
}

func NewFullInviteDecisionRunner(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, role *RolePolicyWriters) (*InviteDecisions, error) {
	runner, err := NewInviteDecisionRunner(ctx, repo, bundle)
	if err != nil || role == nil {
		return runner, err
	}
	if err := role.ValidateFor(repo, bundle); err != nil {
		return nil, err
	}
	return runner.WithInviteServiceOriginIssuer(ctx, role.policy.repo)
}

func validateInviteIntent(ctx context.Context, in kaname.InviteDecisionIntent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if in.Actor.Validate() != nil || (in.Actor.Type != domain.SubjectTypeUser && in.Actor.Type != domain.SubjectTypeServiceAccount) || in.Actor.ID == "*" {
		return iamerr.ErrPermissionDenied
	}
	principal, ok := authzguard.PrincipalSubject(ctx)
	if !ok || principal != string(in.Actor.Type)+":"+string(in.Actor.ID) || string(in.InvitedBy) != authzguard.HumanUserID(ctx) || string(in.GrantedBy) != authzguard.PrincipalUserID(ctx) {
		return iamerr.ErrPermissionDenied
	}
	if in.InviteTTL < 0 || in.Email.Validate() != nil || !nativeQuestionToken(string(in.AccountID)) || !nativeQuestionToken(string(in.CandidateUserID)) || !strings.HasPrefix(string(in.CandidateUserID), domain.PrefixUser) {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if (in.ProjectID == "") != (in.RoleID == "") || (in.ProjectID == "") != (in.BindingID == "") {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if in.ProjectID != "" && (!nativeQuestionToken(string(in.ProjectID)) || !nativeQuestionToken(string(in.RoleID)) || !nativeQuestionToken(string(in.BindingID))) {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	return nil
}
func (p *InviteDecisions) RunInviteDecision(ctx context.Context, in kaname.InviteDecisionIntent, body func(context.Context, kaname.InviteMutationWriter, kaname.PreparedInvite) error) error {
	if p == nil || p.policy == nil || p.policy.repo == nil || body == nil {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if err := validateInviteIntent(ctx, in); err != nil {
		return err
	}
	ordinary := in.ProjectID == "" && in.Actor.Type == domain.SubjectTypeUser
	return runInviteAttempts(ctx, ordinary, func(previous error, conflict *inviteSerializationConflict) error {
		return p.once(ctx, in, body, previous, conflict)
	})
}

type inviteSerializationConflict struct {
	Stage  string `json:"stage"`
	Source string `json:"source,omitempty"`
}

func inviteSerializationSource(stage string, err error) string {
	if stage != "hold-policy" && stage != "recheck-policy" {
		return ""
	}
	return policyFenceSerializationSource(err)
}

// Каждая повторная попытка заново получает RR, RC и закрытый prepared результат.
func runInviteAttempts(ctx context.Context, ordinary bool, once func(error, *inviteSerializationConflict) error) error {
	allSerializationConflicts := true
	var conflicts [authorityEntryAttempts]inviteSerializationConflict
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var conflict *inviteSerializationConflict
		if ordinary {
			conflict = &conflicts[attempt]
		}
		last = once(last, conflict)
		if last == nil {
			return nil
		}
		if ctx.Err() != nil {
			var cleanup *inviteCleanupError
			if errors.As(last, &cleanup) {
				return errors.Join(ctx.Err(), last)
			}
			return ctx.Err()
		}
		var cleanup *inviteCleanupError
		if errors.As(last, &cleanup) || (!policyRetry(last) && !errors.Is(last, iamerr.ErrAborted)) {
			return last
		}
		allSerializationConflicts = allSerializationConflicts && rawSerializationFailure(last)
		if attempt+1 < authorityEntryAttempts {
			if err := shared.WaitSerializationRetry(ctx, last, attempt+1); err != nil {
				return err
			}
		}
	}
	if allSerializationConflicts && ctx.Err() == nil {
		if ordinary {
			slog.WarnContext(ctx, "invite serialization retry budget exhausted", "serialization_conflicts", conflicts)
		}
		return iamerr.Wrapf(iamerr.ErrAborted, "%w", preparedAttemptsExhausted{preparedConflict{cause: last}})
	}
	return errors.Join(iamerr.ErrAborted, last)
}
func (p *InviteDecisions) once(ctx context.Context, in kaname.InviteDecisionIntent, body func(context.Context, kaname.InviteMutationWriter, kaname.PreparedInvite) error,
	previous error, conflict *inviteSerializationConflict) (err error) {
	stage := "acquire-connection"
	if conflict != nil {
		defer func() {
			if rawSerializationFailure(err) {
				*conflict = inviteSerializationConflict{Stage: stage, Source: inviteSerializationSource(stage, err)}
			}
		}()
	}
	conn, err := p.policy.repo.master.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	var reserved *reservedPolicyDiscovery
	if in.Actor.Type == domain.SubjectTypeUser && in.ProjectID == "" {
		stage = "reserve-discovery"
		reserved, err = p.policy.reservePolicyDiscovery(ctx, conn, policyPopulationChanged(previous))
		if reserved != nil {
			defer reserved.close(ctx)
		}
		if err != nil {
			return err
		}
	}
	stage = "open-discovery"
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	// Закрываем RR до RC. Защита дополнительно нужна при любом раннем возврате.
	defer inviteRollback(ctx, snapshot, &err)
	stage = "discover-invite"
	phase, err := readInvitePhase(ctx, snapshot, false)
	if err != nil {
		return err
	}
	if phase.Identity != p.policy.bundle.Identity() {
		return kaname.ErrSemanticIdentityUnavailable
	}
	identity, err := readInviteIdentity(ctx, snapshot, in)
	if err != nil {
		return err
	}
	oldRole, err := inviteRole(ctx, snapshot, in)
	if err != nil {
		return err
	}
	var plan *policyPlan
	var hierarchyGrant *inviteHierarchyGrant
	var bindingGrant *inviteProjectBindingGrant
	var grantSource *resourceSourceCapture
	questions := newNativePolicyQuestions()
	if err = questions.invite(in.Actor, in.AccountID, in.ProjectID, in.RoleID); err != nil {
		return err
	}
	// Считаем logical rows/derived slots, не physical I/O: metadata +
	// person/candidate/issued/membership и итог identity snapshot.
	reads, rows := 2, 6
	req := policyWriteRequest{kind: kaname.AuthorityIdentity, actor: in.Actor, global: true, owners: []kaname.AuthorityOwnerRef{{Kind: "account", ID: string(in.AccountID)}}, nativeQuestions: questions}
	if identity.existing {
		req.mutationSubjects = []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(identity.recipient)}}
	}
	if in.ProjectID != "" {
		req.owners = append(req.owners, kaname.AuthorityOwnerRef{Kind: "project", ID: string(in.ProjectID)})
		req.readRoles = []domain.RoleID{in.RoleID}
		reads += 2
		rows += 2
	}
	// The final clock can turn a replay into an extension after waiting. Stage
	// the negative proof for every potentially extending, already-held pair.
	checkRenewal := identity.status == domain.InviteStatusPending && identity.hasDeadline &&
		identity.membership == domain.MembershipStatePending && in.InviteTTL > 0
	// Only a fresh, role-free service invitation in the enrolled profile can
	// record origin. Existing identities may read it for renewal.
	checkFreshOrigin := !identity.existing && in.Actor.Type == domain.SubjectTypeServiceAccount && in.ProjectID == ""
	checkOriginProfile := checkFreshOrigin || checkRenewal
	var originProfile inviteServiceOriginProfile
	if checkOriginProfile {
		originProfile, err = readInviteServiceOriginProfile(ctx, snapshot)
		if err != nil {
			return err
		}
		reads += inviteServiceOriginProfileReads
		rows += inviteServiceOriginProfileRows
	}
	var ordinaryRenewal bool
	renewalProbes := ordinaryInviteRenewalProbes
	if checkRenewal {
		ordinaryRenewal, err = readOrdinaryInviteRenewal(ctx, snapshot, identity.recipient, in.AccountID, originProfile.enabled())
		if err != nil {
			return err
		}
		if originProfile.enabled() {
			renewalProbes += ordinaryInviteServiceOriginProbes
		}
		reads += renewalProbes
		rows += renewalProbes + 1
	}
	binding := inviteBinding(in, identity.recipient)
	checkDuplicateProject := checkRenewal && !ordinaryRenewal && identity.homeAccount == in.AccountID && in.ProjectID != ""
	var duplicateProject bool
	if checkDuplicateProject {
		duplicateProject, err = readInviteDuplicateProjectGrant(ctx, snapshot, binding)
		if err != nil {
			return err
		}
		reads++
		rows++
	}
	req.consumedReads = reads
	stage = "discover-policy"
	if identity.membership == "" || in.ProjectID != "" {
		budget := preparedAdministrativeReadBudget(ctx)
		if err = chargeNativePolicyBudget(budget, rows, 0); err != nil {
			return err
		}
		life, err := newResourceAttemptLifetime(snapshot.Conn(), p.policy.bundle)
		if err != nil {
			return err
		}
		defer life.close()
		grantSource, err = newResourceSourceCapture(snapshot, budget, life)
		if err != nil {
			return err
		}
		remaining := granteffect.MaxInputBytes
		grantSource.remainingBytes = &remaining
		parents, err := newResourceParentCapture(snapshot, grantSource)
		if err != nil {
			return err
		}
		work := granteffect.NewProofBudget()
		var issuer *initialRegistrationCapture
		var scopes []domain.ScopeAnchor
		if identity.membership == "" {
			hierarchyGrant, err = stageInviteHierarchyGrant(ctx, parents, in, identity, work)
			if err != nil {
				return err
			}
			issuer, scopes = hierarchyGrant.held, hierarchyGrant.scopes
		}
		if in.ProjectID != "" {
			if err = questions.bindingRole(in.Actor, domain.ScopeAnchor{Type: "project", ID: string(in.ProjectID)}, oldRole); err != nil {
				return err
			}
			bindingGrant, err = captureInviteProjectBindingGrant(ctx, parents, binding, identity.recipient, oldRole, in.Actor, in.AccountID, work)
			if err != nil {
				return err
			}
			if issuer != nil {
				if err = issuer.declareInitialObjectIssuer(ctx, in.Actor, scopes, scopes[0], questions); err != nil {
					return err
				}
				req.readRoles = append(req.readRoles, issuer.projectionRoleIDs()...)
			}
			issuer, scopes = bindingGrant.held, bindingGrant.scopes
		}
		req.remainingReceiptBytes = grantSource.remainingBytes
		plan, err = issuer.captureInitialObjectIssuer(ctx, p.policy.repo, scopes, scopes[0], req)
		if err == nil {
			err = grantSource.seal()
		}
		if err != nil {
			return err
		}
	} else {
		plan, err = p.policy.discoverPolicyPlanWithRows(ctx, snapshot, req, rows)
	}
	if err != nil {
		return err
	}
	if plan == nil {
		return kaname.ErrSourceUnconfirmed
	}
	plan.reservedDiscovery = reserved
	if err = policyRollback(ctx, snapshot); err != nil {
		return &inviteCleanupError{err}
	}
	intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityIdentity, Bundle: p.policy.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
	if err = validateAuthorityIntent(intent); err != nil {
		return err
	}
	var origin *inviteServiceOriginAttempt
	if checkFreshOrigin && originProfile.enabled() {
		stage = "issue-service-origin"
		origin, err = p.issueInviteServiceOrigin(ctx, in, originProfile.enrollment)
		if err != nil {
			return err
		}
		defer origin.close()
	}
	stage = "open-writer"
	w, err := enterInviteWriter(ctx, conn.BeginTx, func(ctx context.Context, tx pgx.Tx) (*authorityWriteTx, error) {
		return p.policy.repo.enterAuthority(ctx, tx, intent, []byte("[]"), kaname.AuthorityFenceGlobal, nil, false, "participant", plan)
	})
	if err != nil {
		return err
	}
	defer inviteRollback(ctx, w.tx, &err)
	if err = chargeNativePolicyBudget(plan.nativeBudget, 7, 4); err != nil {
		return err
	}
	if in.ProjectID != "" {
		if err = chargeNativePolicyBudget(plan.nativeBudget, 2, 2); err != nil {
			return err
		}
	}
	stage = "invite-preflight"
	held, err := readInvitePhase(ctx, w.tx, true)
	if err != nil {
		return err
	}
	if held != phase {
		return kaname.ErrAuthorityClassificationChanged
	}
	// Все table/row/FK/sequence ожидания предшествуют финальному protect/clock.
	if _, err = w.tx.Exec(ctx, `SELECT kaname.authority_invite_preflight($1)`, in.ProjectID != ""); err != nil {
		return err
	}
	stage = "recheck-invite"
	current, err := readInviteIdentity(ctx, w.tx, in)
	if err != nil {
		return err
	}
	if current != identity {
		return kaname.ErrAuthorityClassificationChanged
	}
	role, err := inviteRole(ctx, w.tx, in)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(oldRole, role) {
		return kaname.ErrAuthorityClassificationChanged
	}
	held, err = readInvitePhase(ctx, w.tx, true)
	if err != nil {
		return err
	}
	if held != phase {
		return kaname.ErrAuthorityClassificationChanged
	}
	if checkOriginProfile {
		if err = chargeNativePolicyBudget(plan.nativeBudget, inviteServiceOriginProfileRows, inviteServiceOriginProfileReads); err != nil {
			return err
		}
		// The owner installs or changes the enrollment under the same global
		// drain barrier already held by this transaction.
		heldProfile, err := readInviteServiceOriginProfile(ctx, w.tx)
		if err != nil {
			return err
		}
		if heldProfile != originProfile {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	if checkRenewal {
		if err = chargeNativePolicyBudget(plan.nativeBudget, renewalProbes+1, renewalProbes); err != nil {
			return err
		}
		// GLOBAL and invite preflight hold every source table through commit.
		heldRenewal, err := readOrdinaryInviteRenewal(ctx, w.tx, current.recipient, in.AccountID, originProfile.enabled())
		if err != nil {
			return err
		}
		if heldRenewal != ordinaryRenewal {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	if checkDuplicateProject {
		if err = chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
			return err
		}
		heldDuplicate, err := readInviteDuplicateProjectGrant(ctx, w.tx, binding)
		if err != nil {
			return err
		}
		if heldDuplicate != duplicateProject {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	// Acquire every operation and login lock before reading the decision
	// clock. The mutation port is exposed only after all grant checks.
	facade := &inviteMutationFacade{InviteMutationEffects: w, intent: in, identity: identity}
	if in.Operation != nil {
		stage = "hold-invite-operation"
		command, ok := in.Operation.(*accountMemberOperation)
		if !ok || command == nil {
			return kaname.ErrSourceUnconfirmed
		}
		// Share the authority plan's budget even before protectPolicyPlan
		// attaches the protected native read boundary to this writer.
		w.producerBudget = plan.nativeBudget
		facade.held, err = command.attempt(facade, string(identity.recipient))
		if err != nil {
			return err
		}
		if err = facade.held.hold(ctx); err != nil {
			return err
		}
	}
	var hierarchyProjections, bindingProjections map[domain.RoleID]bool
	stage = "hold-policy"
	if err = p.policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	if grantSource != nil {
		stage = "recheck-grant-source"
		if err = recheckInviteGrantCapture(ctx, grantSource, in.Actor, w, plan); err != nil {
			return err
		}
		if hierarchyGrant != nil {
			hierarchyProjections, err = hierarchyGrant.held.observeRoleProjections(ctx, w)
			if err != nil {
				return err
			}
		}
		if bindingGrant != nil {
			bindingProjections, err = bindingGrant.observeRoleProjections(ctx, w)
			if err != nil {
				return err
			}
		}
		stage = "recheck-policy"
		if err = p.policy.protectPolicyPlan(ctx, w, plan); err != nil {
			return err
		}
		if err = grantSource.lifetime.bind(w); err != nil {
			return err
		}
	}
	stage = "authorize-invite"
	if facade.held != nil {
		w.startAuthorityWindow(in.Actor)
	}
	// The target, not a returning person's home, owns this invitation.
	if err = w.requireActiveEffect(ctx, in.AccountID, plan.nativeBudget); err != nil {
		return err
	}
	if err = chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
		return err
	}
	var eligible bool
	if err = w.tx.QueryRow(ctx, `SELECT CASE $1 WHEN 'user' THEN EXISTS(SELECT 1 FROM kaname.users WHERE id=$2 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL) WHEN 'service_account' THEN EXISTS(SELECT 1 FROM kaname.service_accounts WHERE id=$2 AND enabled) ELSE false END`, string(in.Actor.Type), string(in.Actor.ID)).Scan(&eligible); err != nil {
		return err
	}
	if !eligible {
		return iamerr.ErrPermissionDenied
	}
	checker := newInviteAccountChecker(w, p.policy.bundle, in.Actor)
	allowed := false
	for _, relation := range []string{"editor", "admin", "owner"} {
		ok, e := checker.Check(ctx, string(in.Actor.Type)+":"+string(in.Actor.ID), relation, "account:"+string(in.AccountID))
		if e != nil {
			return e
		}
		allowed = allowed || ok
		if allowed {
			break
		}
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	issuedExpiry := inviteExpiryAt(w.fence.decisionAt, in.InviteTTL)
	// The held account decision covers the one existing membership when the
	// recipient has no additional recorded sources. A broader extension needs
	// a separate Grant proof for the newly available effects.
	renewalDenied := current.extendsFiniteDeadline(issuedExpiry) && !ordinaryRenewal
	projectRenewalDenied := renewalDenied && checkDuplicateProject
	if renewalDenied && !projectRenewalDenied {
		// A restaged or repeated invite to a secondary account can observe the
		// PENDING pair already inserted. Its home account must still be known.
		secondaryAccount := current.homeAccount != "" && current.homeAccount != in.AccountID
		absentOrPending := current.membership == "" || current.membership == domain.MembershipStatePending
		if !in.AllowMembershipAtExistingDeadline || in.ProjectID != "" ||
			!secondaryAccount || !absentOrPending || !current.expiresAt.After(w.fence.decisionAt) {
			return iamerr.ErrPermissionDenied
		}
		// The hierarchy grant below still authorizes any new membership. Its
		// activation uses the already-issued window for the global person.
		issuedExpiry = current.expiresAt
	}
	semantic := newSemanticAuthorityWriter(w, p.policy.bundle)
	if grantSource != nil {
		if plan.native == nil || w.nativeRead == nil || w.nativeRead.boundary != plan.native {
			return kaname.ErrSourceUnconfirmed
		}
		issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: semantic, actor: in.Actor, nativeDeclared: len(plan.native.questions) != 0}
		if hierarchyGrant != nil {
			err = hierarchyGrant.require(ctx, issuer, hierarchyProjections)
		}
		if err == nil && bindingGrant != nil {
			err = bindingGrant.require(ctx, issuer, bindingProjections)
		}
		if err != nil {
			if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
				return iamerr.ErrPermissionDenied
			}
			return normalizeInviteProjectRenewalDenial(err, projectRenewalDenied)
		}
	}
	if in.ProjectID != "" {
		// scopeObjects читает project и account вне actor collector.
		if err = chargeNativePolicyBudget(plan.nativeBudget, 2, 2); err != nil {
			return err
		}
		if err = grantpolicy.RequireBinding(ctx, semantic, in.Actor, granteffect.Binding{SourceID: string(binding.ID), Role: role, Scope: domain.ScopeAnchor{Type: "project", ID: string(in.ProjectID)}, Target: binding.Target, Subjects: binding.Subjects, CapabilityVersion: 1}); err != nil {
			return normalizeInviteProjectRenewalDenial(err, projectRenewalDenied)
		}
	}
	if projectRenewalDenied {
		// Reaching the duplicate requires the same OLD authorization as issuing
		// it. Report the strict grant conflict before any invitation writes.
		if !duplicateProject {
			return iamerr.ErrPermissionDenied
		}
		scope := string(binding.ResourceType) + ":" + binding.ResourceID
		return iamerr.Wrapf(iamerr.ErrAlreadyExists, "%s", duplicateBindingGrantText(string(current.recipient), scope))
	}
	stage = "apply-invite"
	if facade.held != nil {
		if err = w.commandWindow.seal(w, in.Actor); err != nil {
			return err
		}
		facade.held.proof = w.commandWindow
	}
	if origin != nil {
		if err = chargeNativePolicyBudget(plan.nativeBudget, inviteServiceOriginWriteProbes, inviteServiceOriginWriteProbes); err != nil {
			return err
		}
		if err = origin.challenge(ctx, w.tx); err != nil {
			return err
		}
	}
	prepared := &preparedInvite{recipient: identity.recipient, binding: binding, at: w.fence.decisionAt}
	facade.bindings = &inviteBindingWriter{WriterIface: semantic.AccessBindingsW(), prepared: prepared}
	facade.expiresAt = issuedExpiry
	facade.insertPending = w.UsersW().InsertPending
	facade.serviceOrigin = origin
	if err = body(ctx, facade, prepared); err != nil {
		return err
	}
	// Ошибка подготовленной записи запрещает commit всей попытки,
	// даже если тело приглашения не вернуло её.
	if facade.inviteeErr != nil {
		return facade.inviteeErr
	}
	if origin != nil && !origin.recorded {
		return kaname.ErrSourceUnconfirmed
	}
	// A new account path changes the existing user's selector inputs.
	// Hold the reconcile intent in the same transaction as the new pair.
	if facade.existingUserJoined {
		if err = w.EmitReconcileEvent(ctx, reconcile_outbox.EventUpsert, "iam.user", string(identity.recipient)); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if facade.held != nil && facade.completeChange == nil {
		return kaname.ErrSourceUnconfirmed
	}
	if facade.completeChange != nil {
		if err = facade.completeChange(ctx); err != nil {
			return err
		}
	}
	stage = "commit-invite"
	return w.Commit(ctx)
}

func normalizeInviteProjectRenewalDenial(err error, renewalDenied bool) error {
	if renewalDenied && (errors.Is(err, iamerr.ErrPermissionDenied) || status.Code(err) == codes.PermissionDenied) {
		return iamerr.ErrPermissionDenied
	}
	return err
}

// Embedded порт намеренно узкий: lifecycle owner не становится частью callback.
type inviteMutationFacade struct {
	kaname.InviteMutationEffects
	held               *memberAttempt
	completeChange     func(context.Context) error
	bindings           ab.WriterIface
	intent             kaname.InviteDecisionIntent
	identity           inviteIdentityPlan
	insertPending      func(context.Context, domain.User, time.Time) (domain.User, bool, error)
	expiresAt          time.Time
	serviceOrigin      *inviteServiceOriginAttempt
	inviteeErr         error
	existingUserJoined bool
}

func (w *inviteMutationFacade) Users() person.ReaderIface {
	return inviteMembershipResult{ReaderIface: w.InviteMutationEffects.Users(), owner: w}
}

type inviteMembershipResult struct {
	person.ReaderIface
	owner *inviteMutationFacade
}

func (r inviteMembershipResult) Membership(ctx context.Context, user domain.UserID, account domain.AccountID) (domain.Membership, error) {
	w := r.owner
	if w.inviteeErr != nil {
		return domain.Membership{}, w.inviteeErr
	}
	if user != w.identity.recipient || account != w.intent.AccountID {
		w.inviteeErr = kaname.ErrInvalidAuthorityFencePlan
		return domain.Membership{}, w.inviteeErr
	}
	m, err := r.ReaderIface.Membership(ctx, user, account)
	if err == nil && (m.UserID != user || m.AccountID != account || m.State != w.identity.postimage(w.expiresAt).membership) {
		err = kaname.ErrAuthorityClassificationChanged
	}
	if err != nil {
		w.inviteeErr = err
		return domain.Membership{}, err
	}
	return m, nil
}

func (w *inviteMutationFacade) AccessBindingsW() ab.WriterIface { return w.bindings }

// A retry chooses a fresh decision clock. The callback cannot extend the
// global activation deadline beyond the input assessed by this attempt.
func inviteExpiryAt(at time.Time, ttl time.Duration) time.Time {
	if ttl == 0 {
		return time.Time{}
	}
	return at.Add(ttl).UTC().Truncate(time.Microsecond)
}

func (w *inviteMutationFacade) InsertPendingInvitee(ctx context.Context, candidate domain.User) (domain.User, bool, error) {
	if w.inviteeErr != nil {
		return domain.User{}, false, w.inviteeErr
	}
	if candidate.ID != w.intent.CandidateUserID || candidate.AccountID != w.intent.AccountID ||
		candidate.Email != w.intent.Email || candidate.InvitedBy != w.intent.InvitedBy ||
		candidate.InviteStatus != domain.InviteStatusPending {
		w.inviteeErr = kaname.ErrInvalidAuthorityFencePlan
		return domain.User{}, false, w.inviteeErr
	}
	// Арбитр по почте вправе вернуть уже известную глобальную личность.
	// Она должна совпасть с protected reread до выдачи и вставки членства.
	user, inserted, err := w.insertPending(ctx, candidate, w.expiresAt)
	if err != nil {
		w.inviteeErr = err
		return domain.User{}, false, err
	}
	expected := w.identity.postimage(w.expiresAt)
	if user.ID != w.identity.recipient || inserted == w.identity.existing ||
		user.InviteStatus != expected.status || !user.InviteExpiresAt.Equal(expected.expiresAt) {
		w.inviteeErr = kaname.ErrAuthorityClassificationChanged
		return domain.User{}, false, w.inviteeErr
	}
	if w.serviceOrigin != nil {
		if user.AccountID != w.intent.AccountID || user.InvitedBy != "" {
			w.inviteeErr = kaname.ErrAuthorityClassificationChanged
			return domain.User{}, false, w.inviteeErr
		}
		if err = w.serviceOrigin.record(ctx); err != nil {
			w.inviteeErr = err
			return domain.User{}, false, err
		}
	}
	w.existingUserJoined = w.identity.existing && w.identity.membership == ""
	return user, inserted, nil
}

type inviteBindingWriter struct {
	ab.WriterIface
	prepared *preparedInvite
}

func (w *inviteBindingWriter) Insert(ctx context.Context, b domain.AccessBinding) (domain.AccessBinding, error) {
	if w.prepared.binding.ID == "" || !reflect.DeepEqual(b, w.prepared.Binding()) {
		return domain.AccessBinding{}, kaname.ErrInvalidAuthorityFencePlan
	}
	return w.WriterIface.Insert(ctx, b)
}

var _ kaname.InviteDecisionRunner = (*InviteDecisions)(nil)

// Entry не повторяется отдельно от RR. Неудачный rollback терминален и хранит
// исходную SQL ошибку, отмену и ошибку cleanup в одной цепочке.
func enterInviteWriter(ctx context.Context, begin func(context.Context, pgx.TxOptions) (pgx.Tx, error), enter func(context.Context, pgx.Tx) (*authorityWriteTx, error)) (*authorityWriteTx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tx, err := begin(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	w, err := enter(ctx, tx)
	if err == nil {
		return w, nil
	}
	if cleanup := policyRollback(ctx, tx); cleanup != nil {
		return nil, &inviteCleanupError{errors.Join(err, ctx.Err(), cleanup)}
	}
	if ctx.Err() != nil {
		return nil, errors.Join(ctx.Err(), err)
	}
	return nil, err
}
