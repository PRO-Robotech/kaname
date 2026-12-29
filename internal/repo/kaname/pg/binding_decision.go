// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (p *GrantPolicyWriters) RunBindingDecision(ctx context.Context, actor domain.Subject, proposed domain.AccessBinding, create bool,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	return p.runBindingDecision(ctx, actor, proposed, create, nil, nil, false, tuples, apply)
}

// kaname#1034, kaname#986: захваченный ID не меняется даже при serialization retry.
func (p *GrantPolicyWriters) RunDelegatedBindingDecision(ctx context.Context, actor domain.Subject, proposed domain.AccessBinding,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	if actor.Type != domain.SubjectTypeServiceAccount {
		return iamerr.ErrPermissionDenied
	}
	captured := proposed.DelegationID
	return p.runBindingDecision(ctx, actor, proposed, true, &captured, nil, false, tuples, apply)
}
func (p *GrantPolicyWriters) runBindingDecision(ctx context.Context, actor domain.Subject, proposed domain.AccessBinding, create bool,
	captured *domain.GrantDelegationID, metadata *kaname.BindingMetadataDecision, checkOnly bool, tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	if (!create && !checkOnly && metadata == nil) || (metadata != nil && (create || metadata.ID != proposed.ID)) {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if p == nil || p.repo == nil || apply == nil || proposed.ID == "" || actor.Validate() != nil {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if create && len(proposed.AccessLabels) != 0 {
		if captured != nil || proposed.DelegationID != "" || proposed.System ||
			proposed.Scope.ValidateAgainst(string(proposed.ResourceType), proposed.ResourceID) != nil ||
			!p.repo.fullContractMatches(p.bundle) {
			return iamerr.ErrFailedPrecondition
		}
		if err := proposed.AccessLabels.Validate(); err != nil {
			return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument access_labels: %s", err)
		}
		proposed.Labels = maps.Clone(proposed.Labels)
		proposed.AccessLabels = maps.Clone(proposed.AccessLabels)
	}
	if metadata != nil && metadata.ApplyAccessLabels {
		if !p.repo.fullContractMatches(p.bundle) {
			return iamerr.ErrFailedPrecondition
		}
		if err := metadata.AccessLabels.Validate(); err != nil {
			return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument access_labels: %s", err)
		}
		copy := *metadata
		copy.Labels, copy.AccessLabels = maps.Clone(copy.Labels), maps.Clone(copy.AccessLabels)
		metadata = &copy
	}
	return runBindingDecisionAttempts(ctx, create, func(previous error) error {
		return p.bindingDecisionOnce(ctx, actor, proposed, create, captured, metadata, checkOnly, tuples, apply, nil, previous)
	})
}

func runBindingDecisionAttempts(ctx context.Context, confirmCreateRollback bool, once func(error) error) error {
	allSerializationConflicts := confirmCreateRollback
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		last = once(last)
		if last == nil {
			return nil
		}
		if preparedCleanupFailed(last) {
			return last
		}
		// Both create admission and the worker report the public conflict only
		// after a database-confirmed abort on every attempt. The operations
		// repository gives the worker's stored result its terminal wording.
		allSerializationConflicts = allSerializationConflicts && rawSerializationFailure(last)
		var pe *pgconn.PgError
		if !errors.Is(last, kaname.ErrAuthorityClassificationChanged) && !errors.Is(last, iamerr.ErrAborted) && status.Code(last) != codes.Aborted && (!errors.As(last, &pe) || (pe.Code != "40001" && pe.Code != "40P01")) {
			return last
		}
		if attempt+1 < authorityEntryAttempts {
			if err := shared.WaitSerializationRetry(ctx, last, attempt+1); err != nil {
				return err
			}
		}
	}
	if allSerializationConflicts && ctx.Err() == nil {
		return iamerr.Wrapf(iamerr.ErrAborted, "%w", preparedAttemptsExhausted{preparedConflict{cause: last}})
	}
	return fmt.Errorf("binding decision retry exhausted: %w", errors.Join(iamerr.ErrAborted, last))
}

func bindingCreateSerializationSource(stage string, err error) string {
	if stage != "hold-authority" && stage != "recheck-authority" {
		return ""
	}
	return policyFenceSerializationSource(err)
}

func (p *GrantPolicyWriters) bindingDecisionOnce(ctx context.Context, actor domain.Subject, proposed domain.AccessBinding, create bool,
	captured *domain.GrantDelegationID, metadata *kaname.BindingMetadataDecision, checkOnly bool, tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error,
	enrolled *enrolledBindingCreateAttempt, previous error) (decisionErr error) {
	var timing *kaname.BindingDecisionTiming
	if create && captured == nil && metadata == nil && enrolled == nil && len(proposed.AccessLabels) == 0 {
		ctx, timing = kaname.BeginBindingDecisionTiming(ctx, checkOnly)
		if timing != nil {
			defer endBindingDecisionTiming(timing)
		}
	}
	stage := "acquire-connection"
	if failure := kaname.BindingCreateFailureFromContext(ctx); failure != nil {
		*failure = kaname.BindingCreateFailure{}
		defer func() {
			// The write callback can already have recorded a more specific failure
			// before converting the repository error to a public status.
			if decisionErr != nil && failure.Stage == "" {
				failure.Record(stage, decisionErr)
				if checkOnly && create {
					failure.SerializationSource = bindingCreateSerializationSource(stage, decisionErr)
				}
			}
		}()
	}
	conn, err := p.repo.master.Acquire(ctx)
	if err != nil {
		return mapErr(err, "", "")
	}
	if timing != nil {
		timing.PoolReadyNS = kaname.BindingClockNS()
	}
	defer conn.Release()

	var reserved *reservedPolicyDiscovery
	if create && enrolled == nil && len(proposed.AccessLabels) == 0 {
		stage = "reserve-discovery"
		reserved, err = p.reservePolicyDiscovery(ctx, conn, policyPopulationChanged(previous))
		if reserved != nil {
			defer reserved.close(ctx)
		}
		if err != nil {
			return err
		}
	}
	stage = "open-discovery"
	if timing != nil {
		timing.RRStartNS = kaname.BindingClockNS()
	}
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return mapErr(err, "", "")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		rollback := snapshot.Rollback(cleanup)
		if decisionErr != nil {
			decisionErr = preparedEntryFailure(decisionErr, rollback)
		}
	}()
	stage = "discover-binding-input"
	reader := &readTx{tx: snapshot}
	b := proposed
	if !create {
		b, err = reader.AccessBindings().Get(ctx, proposed.ID)
		if err != nil {
			return err
		}
		b.Subjects, err = reader.AccessBindings().ListSubjects(ctx, b.ID)
		if err != nil {
			return err
		}
	} else if len(b.Subjects) == 0 {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	// Discovery не судит authority: фиксирует ID до fences. Решение повторяется
	// после всех waits. Отсутствие/замена GD не открывает обычный fallback.
	if captured != nil {
		if *captured == "" {
			account := domain.AccountID(b.ResourceID)
			switch b.ResourceType {
			case "account":
			case "project":
				project, e := reader.Projects().Get(ctx, domain.ProjectID(b.ResourceID))
				if e != nil {
					return e
				}
				account = project.AccountID
			default:
				return iamerr.ErrPermissionDenied
			}
			gd, e := reader.AccessBindings().GrantDelegations().ActiveFor(ctx, account, domain.ServiceAccountID(actor.ID))
			if e != nil {
				return e
			}
			*captured = gd.ID
		}
		b.DelegationID = *captured
		gd, e := reader.AccessBindings().GrantDelegations().Get(ctx, *captured)
		if e != nil {
			return e
		}
		if !gd.Active() || !gd.IsDelegate(string(actor.Type), string(actor.ID)) {
			return iamerr.ErrPermissionDenied
		}
	}
	b.Subjects, err = domain.NormalizeSubjects(b.Subjects, b.SubjectType, b.SubjectID)
	if err != nil {
		return err
	}
	// Только отрицательный admission в том же RR до owner/epoch discovery.
	// Положительный результат не заменяет поздний KEY SHARE и final OLD gates.
	var recipientRows, recipientReads int
	stage = "discover-recipients"
	if create {
		recipientRows, recipientReads, err = bindingRecipientDiscovery(ctx, snapshot, b.Subjects)
		if err != nil {
			return err
		}
	}
	var role domain.Role
	var bindingRoleRead *bindingPolicyRoleRead
	var readRoles []domain.RoleID
	roleID := b.RoleID
	stage = "read-role-for-discovery"
	if roleID != "" {
		if create && captured == nil && metadata == nil && enrolled == nil && len(b.AccessLabels) == 0 && b.DelegationID == "" && !b.System {
			role, bindingRoleRead, err = readOrdinaryBindingRole(ctx, snapshot, roleID)
		} else {
			role, err = reader.Roles().Get(ctx, roleID)
		}
		if err != nil {
			return err
		}
		readRoles = append(readRoles, roleID)
	} else if create || !b.System || b.GrantedRelation == "" {
		return kaname.ErrSourceUnconfirmed
	}
	owners := []kaname.AuthorityOwnerRef{}
	// Metadata меняет binding-AS-OBJECT; explicit target registration rows могут
	// лежать вне scope. До полноценного typed target planner выбираем global
	// перед locks, не присваивая им аккаунт якоря по имени.
	protectedCreate := create && (!checkOnly || enrolled != nil) && len(b.AccessLabels) != 0
	global := reserved != nil || enrolled != nil || protectedCreate || captured != nil || !create || len(b.Target.Resources) > 0 || len(b.HeldTargets) > 0
	switch string(b.ResourceType) {
	case "account", "project":
		owners = append(owners, kaname.AuthorityOwnerRef{Kind: string(b.ResourceType), ID: b.ResourceID})
	default:
		global = true
	}
	if !create {
		owners = append(owners, kaname.AuthorityOwnerRef{Kind: "binding", ID: string(b.ID)})
	}
	for _, recipient := range b.Subjects {
		switch recipient.Type {
		case domain.SubjectTypeGroup, domain.SubjectTypeServiceAccount:
			owners = append(owners, kaname.AuthorityOwnerRef{Kind: string(recipient.Type), ID: string(recipient.ID)})
		case domain.SubjectTypeUser:
			if recipient.ID == "*" {
				global = true
			}
		default:
			global = true
		}
	}
	var emitted []ab.RelationTuple
	if tuples != nil {
		emitted = tuples(b, role)
	}
	stage = "discover-tuple-scopes"
	additionalSet := map[string]bool{}
	for _, tuple := range emitted {
		// Новый parent ещё отсутствует в DB; equality с полным proposed carrier
		// проверяется здесь, а после INSERT тот же emitter проверяет DB backstop.
		if create && tuple.Object == "iam_access_binding:"+string(b.ID) && tuple.Relation == string(b.ResourceType) && tuple.User == string(b.ResourceType)+":"+b.ResourceID {
			continue
		}
		raw, e := json.Marshal(map[string]any{"event_type": "fga.tuple.write", "payload": map[string]string{"user": tuple.User, "relation": tuple.Relation, "object": tuple.Object}})
		if e != nil {
			return e
		}
		var scopes groupMembershipScope
		if e = snapshot.QueryRow(ctx, `SELECT accounts,global_scope FROM kaname.authority_protocol_row_scopes('fga_outbox',$1::jsonb)`, raw).Scan(&scopes.accounts, &scopes.global); e != nil {
			return e
		}
		global = global || scopes.global
		for _, a := range scopes.accounts {
			additionalSet[a] = true
		}
	}
	additionalIDs := make([]string, 0, len(additionalSet))
	for id := range additionalSet {
		additionalIDs = append(additionalIDs, id)
	}
	slices.Sort(additionalIDs)
	additional := make([]domain.AccountID, len(additionalIDs))
	for i, id := range additionalIDs {
		additional[i] = domain.AccountID(id)
	}
	// D5 требует отдельного полного issuer census; здесь подключён только D1
	// и metadata. Никакой вопрос не выводится из раннего положительного ответа.
	stage = "discover-authority"
	var questions *nativePolicyQuestions
	if captured == nil {
		questions = newNativePolicyQuestions()
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		if create {
			err = questions.bindingRole(actor, scope, role)
		} else {
			err = questions.bindingMetadata(actor, b)
		}
		if err != nil {
			return err
		}
	}
	request := policyWriteRequest{consumedReads: recipientReads, nativeQuestions: questions, actor: actor, kind: kaname.AuthorityBinding, owners: owners, mutationSubjects: b.Subjects, readRoles: readRoles, bindingRoleRead: bindingRoleRead, additionalAccounts: additional, global: global}
	var metadataGrant *metadataGrantCapture
	var protectedUpdate *bindingProtectedUpdate
	var objectGrant *bindingObjectCreationGrant
	var budgets []*relverdict.AdministrativeReadBudget
	if protectedCreate {
		p, err = p.WithCapturedProducerSources()
		if err != nil {
			return err
		}
		objectGrant, err = p.captureBindingObjectCreationGrant(ctx, snapshot, b, &request)
		if err != nil {
			return fmt.Errorf("capture proposed binding recipient sources: %w", err)
		}
		source := objectGrant.held.source
		defer source.lifetime.close()
		if err = chargeNativePolicyBudget(source.budget, recipientRows, 0); err != nil {
			return err
		}
		budgets = append(budgets, source.budget)
	}
	if metadata != nil && (metadata.ApplyLabels || metadata.ApplyAccessLabels) {
		if metadata.ApplyAccessLabels && (b.Scope.ValidateAgainst(string(b.ResourceType), b.ResourceID) != nil || b.System || b.DelegationID != "") {
			return iamerr.ErrFailedPrecondition
		}
		metadataGrant, err = p.captureBindingMetadataGrant(ctx, snapshot, b, *metadata)
		if err != nil {
			return err
		}
		defer metadataGrant.source.lifetime.close()
		if err = metadataGrant.addBindingGrantQuestions(&request); err != nil {
			return err
		}
		budgets = append(budgets, metadataGrant.source.budget)
		if metadataGrant.retained != nil {
			protectedUpdate, err = captureBindingProtectedUpdate(ctx, snapshot, metadataGrant.source.budget, *metadata)
			if err != nil {
				return err
			}
		}
	}
	plan, err := p.discoverPolicyPlanWithRows(ctx, snapshot, request, recipientRows, budgets...)
	if err != nil {
		// Приёмка скрывает отсутствующий источник так же, как отсутствующий
		// объект. Этот признак также исключает переход к делегированной проверке.
		var pe *pgconn.PgError
		if create && checkOnly && errors.As(err, &pe) && pe.Code == "P1035" {
			return iamerr.ErrNotFound
		}
		return err
	}
	plan.reservedDiscovery = reserved
	stage = "commit-discovery"
	begin := conn.BeginTx
	if timing != nil {
		begin = measureBindingDecisionRC(timing, snapshot.Conn(), begin)
	}
	if err = snapshot.Commit(ctx); err != nil {
		return err
	}
	if timing != nil {
		timing.RRDoneNS = kaname.BindingClockNS()
	}
	stage = "open-writer"
	var w *authorityWriteTx
	if enrolled != nil {
		w, err = enrolled.enter(ctx, conn.Conn(), plan, actor, b.ID, checkOnly)
	} else {
		w, err = p.repo.coordinatedAuthorityWriterWithBegin(ctx, plan.intent(p.bundle), "decision", begin, plan)
	}
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		rollback := w.Rollback(cleanup)
		if decisionErr != nil {
			decisionErr = preparedEntryFailure(decisionErr, rollback)
		}
	}()
	stage = "hold-authority"
	if protectedUpdate != nil {
		if err = protectedUpdate.prepare(ctx, w.tx, plan, actor); err != nil {
			return err
		}
	}
	if err = p.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	if b.DelegationID != "" {
		_, active, e := w.AccessBindingsW().GrantDelegationsW().HoldActive(ctx, b.DelegationID)
		if e != nil {
			return e
		}
		if !active {
			return iamerr.ErrFailedPrecondition
		}
	}
	if !create {
		store := &reconcileStore{tx: w.tx}
		if err = store.AcquireBindingLock(ctx, b.ID); err != nil {
			return err
		}
		if _, err = w.AccessBindingsW().GetForDeactivation(ctx, b.ID); err != nil {
			return err
		}
	}
	if types := b.Target.DistinctTypes(); len(types) > 0 {
		live, lockErr := w.AccessBindingsW().LockLiveTargetTypes(ctx, types)
		if lockErr != nil {
			return lockErr
		}
		if enrolled != nil && len(live) != len(types) {
			return iamerr.ErrFailedPrecondition
		}
	}
	if enrolled == nil {
		if err = holdRegisteredKeys(ctx, w.tx, b.HeldTargets, func(ref domain.ResourceRef) error {
			return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "target resource %s %s was unregistered before the access binding was written", ref.Type, ref.ID)
		}); err != nil {
			return err
		}
	}
	stage = "hold-role"
	var prepaid kaname.SourceReadCost
	if roleID != "" {
		prepaid, err = holdBindingRoleForPreparation(ctx, w, role, create && (!checkOnly || captured == nil), create && !checkOnly)
		if err != nil {
			return err
		}
	}
	// Только точный уже вычисленный emitter set. Новые locks после решения не
	// прячут ожидание обычной folded row до expiry actor authority.
	stage = "hold-relation-facts"
	foldTuples := emitted
	if enrolled != nil && checkOnly {
		foldTuples = nil
	}
	for _, tuple := range foldTuples {
		typ, id, ok := strings.Cut(tuple.Object, ":")
		if !ok {
			return kaname.ErrInvalidAuthorityFencePlan
		}
		subject := tuple.User
		if subject == "user:*" {
			subject = "system_class:authenticated"
			if tuple.Relation == "v_get" {
				subject = "system_class:anonymous"
			}
		}
		if _, err = w.tx.Exec(ctx, `SELECT 1 FROM kaname.relation_fact WHERE object_type=$1 AND object_id=$2 AND relation=$3 AND subject=$4 FOR UPDATE`, typ, id, tuple.Relation, subject); err != nil {
			return err
		}
	}
	if protectedUpdate != nil {
		if err = grantMutationPreflight(ctx, w.tx, "binding_protected_update"); err != nil {
			return err
		}
		if err = protectedUpdate.freeze(ctx, w, plan, actor, p.bundle); err != nil {
			return err
		}
	} else if enrolled != nil {
		if err = enrolled.prepare(ctx, w, b, actor, prepaid, checkOnly); err != nil {
			return err
		}
	} else {
		stage = "preflight-write"
		if err = bindingDecisionPreflight(ctx, w.tx, b, create); err != nil {
			return err
		}
		stage = "prepare-sequence"
		if err = prepareBindingSequenceProgram(ctx, w, b, actor, prepaid, metadata, create, checkOnly); err != nil {
			return err
		}
	}
	if objectGrant != nil {
		if err = prepareBindingObjectLabelAuthority(ctx, w, b.ID, "hold", enrolled != nil); err != nil {
			return err
		}
		if err = objectGrant.recheck(ctx, w, plan); err != nil {
			return fmt.Errorf("recheck proposed binding recipient sources: %w", err)
		}
	}
	if metadataGrant != nil {
		if err = metadataGrant.recheck(ctx, w); err != nil {
			return err
		}
		if err = metadataGrant.verifyProjections(ctx, newSemanticAuthorityWriter(w, p.bundle)); err != nil {
			return err
		}
	}
	if enrolled != nil && !checkOnly {
		if err = enrolled.reserve(ctx, w, b.ID); err != nil {
			return err
		}
	}
	stage = "recheck-authority"
	if err = p.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	stage = "finalize-sequence"
	if timing != nil {
		timing.ProtectedNS = kaname.BindingClockNS()
	}
	finalize := `SELECT kaname.authority_binding_sequence_finalize_v3()`
	if enrolled != nil {
		finalize = `SELECT kaname.authority_binding_gen1_create_phase_v1('finalize',NULL,0,0)`
	}
	if _, err = w.tx.Exec(ctx, finalize); err != nil {
		return err
	}
	if timing != nil {
		timing.FinalizedNS = kaname.BindingClockNS()
	}
	// Повторный read под защитой возвращает актуальное состояние, а не proposal
	// как основание полномочий. OLD grant fields у metadata Update неизменяемы.
	stage = "read-authorized-binding"
	if !create {
		b, err = w.AccessBindings().Get(ctx, b.ID)
		if err != nil {
			return err
		}
		b.Subjects, err = w.AccessBindings().ListSubjects(ctx, b.ID)
		if err != nil {
			return err
		}
	}
	if err = w.requireActiveBinding(ctx, b, plan.nativeBudget); err != nil {
		return err
	}
	if b.RoleID != roleID {
		return kaname.ErrAuthorityClassificationChanged
	}
	if roleID != "" {
		role, err = w.Roles().Get(ctx, roleID)
		if err != nil {
			return err
		}
	}
	semantic := newSemanticAuthorityWriter(w, p.bundle)
	if objectGrant != nil {
		if err = prepareBindingObjectLabelAuthority(ctx, w, b.ID, "require", enrolled != nil); err != nil {
			return err
		}
		if err = objectGrant.authorize(ctx, semantic); err != nil {
			if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
				return iamerr.ErrPermissionDenied
			}
			return err
		}
	}
	if !create {
		if err = requireBindingUpdateMethod(ctx, semantic, actor, b.ID); err != nil {
			return err
		}
	}
	if metadataGrant != nil {
		if err = metadataGrant.source.lifetime.bind(w); err != nil {
			return err
		}
		if err = metadataGrant.authorize(ctx, semantic, actor); err != nil {
			return err
		}
	}
	stage = "apply-grant"
	callback, err := newBindingCallbackWriter(semantic, plan, b, role, create, !checkOnly)
	if err != nil {
		return err
	}
	if protectedUpdate != nil {
		callback = &protectedBindingMetadataTx{semanticAuthorityWriteTx: semantic, tx: w.tx, budget: w.producerBudget,
			actor: actor, staged: protectedUpdate}
	}
	if timing != nil {
		timing.ApplyStartNS = kaname.BindingClockNS()
	}
	if enrolled != nil {
		err = enrolled.apply(ctx, w.tx, callback, b, role, actor, checkOnly)
	} else {
		err = apply(ctx, callback, b, role)
	}
	if err != nil {
		if objectGrant != nil && errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			return iamerr.ErrPermissionDenied
		}
		return err
	}
	if timing != nil {
		timing.AppliedNS = kaname.BindingClockNS()
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if timing != nil && checkOnly {
		timing.SendNS = kaname.BindingClockNS()
		defer confirmBindingDecisionEnd(timing, &decisionErr, w.tx)
	}
	// Проверочный callback никогда не фиксирует транзакцию: даже побочный
	// журнал, не являющийся domain write, не может пережить этот режим.
	if checkOnly {
		rollback := w.Rollback(ctx)
		if rollback == pgx.ErrTxClosed {
			return rollback
		}
		return preparedEntryFailure(nil, rollback)
	}
	stage = "record-operation-effect"
	if err = shared.RecordOperationEffect(ctx, w); err != nil {
		return err
	}
	if timing != nil {
		effectNS := kaname.BindingClockNS()
		if _, ok := shared.OperationExecutionFromContext(ctx); ok {
			timing.EffectNS = effectNS
			timing.Effect = true
		}
	}
	if enrolled != nil {
		enrolled.commitStarted = true
	}
	stage = "commit-write"
	if timing != nil {
		timing.SendNS = kaname.BindingClockNS()
		defer confirmBindingDecisionEnd(timing, &decisionErr, w.tx)
	}
	return w.Commit(ctx)
}

func readOrdinaryBindingRole(ctx context.Context, snapshot pgx.Tx, id domain.RoleID) (domain.Role, *bindingPolicyRoleRead, error) {
	// The census reads kaname.roles. Qualify the same relation here so the proof
	// cannot come from a relation selected through the search path.
	role, err := (&roleReader{tx: snapshot}).get(ctx, id, "kaname.roles")
	if err != nil {
		return domain.Role{}, nil, err
	}
	// authority_protocol_row_account returns a nonempty account_id directly.
	// A cluster definition has NULL account_id and project_id by the tier XOR.
	// A project definition still needs the database's project-to-account lookup.
	if role.AccountID != "" || (role.IsSystem && role.ClusterID != "" && role.AccountID == "" && role.ProjectID == "") {
		return role, &bindingPolicyRoleRead{snapshot: snapshot, id: string(role.ID), account: string(role.AccountID)}, nil
	}
	return role, nil, nil
}

func requireBindingUpdateMethod(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, id domain.AccessBindingID) error {
	allowed, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), "v_update", "iam_access_binding:"+string(id))
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	return nil
}

var _ kaname.BindingDecisionRunner = (*GrantPolicyWriters)(nil)
var _ kaname.DelegatedBindingDecisionRunner = (*GrantPolicyWriters)(nil)

// Порт собирается из одного receiver: вставка и повышение версии используют
// исходный writer и его транзакцию. Остальные методы сохраняют прежний порт.
func (w *semanticAuthorityWriteTx) AccessBindingsW() ab.WriterIface {
	return &capabilityBindingWriter{WriterIface: w.authorityWriteTx.AccessBindingsW(), tx: w.tx}
}

type capabilityBindingWriter struct {
	ab.WriterIface
	tx pgx.Tx
}

func (w *capabilityBindingWriter) BindingCapabilityVersion() int { return 1 }

func (w *capabilityBindingWriter) Insert(ctx context.Context, b domain.AccessBinding) (domain.AccessBinding, error) {
	if err := prepareOperationCreation(ctx, w.tx, preparedAdministrativeReadBudget(ctx)); err != nil {
		return domain.AccessBinding{}, err
	}
	var created domain.AccessBinding
	var err error
	if len(b.AccessLabels) != 0 {
		if _, err := domain.NormalizeSubjects(b.Subjects, "", ""); err != nil {
			return domain.AccessBinding{}, kaname.ErrSourceUnconfirmed
		}
		created, err = scanAB(w.tx.QueryRow(ctx,
			`SELECT `+abCols+` FROM kaname.authority_binding_create_protected_insert_v1($1::text)`, string(b.ID)))
		if err == nil && !maps.Equal(created.AccessLabels, b.AccessLabels) {
			return domain.AccessBinding{}, kaname.ErrSourceUnconfirmed
		}
		if err != nil {
			var pgerr *pgconn.PgError
			if errors.As(err, &pgerr) && (pgerr.Code == "23505" || pgerr.Code == "23503") {
				err = mapErr(err, "", bindingCreateConflictHint(b))
			} else {
				err = mapBindingObjectLabelError(err)
			}
		}
	} else {
		created, err = w.insertOrdinary(ctx, b)
	}
	if err != nil {
		return domain.AccessBinding{}, err
	}
	tag, err := w.tx.Exec(ctx, `UPDATE kaname.access_bindings SET grant_capability_version=1 WHERE id=$1 AND grant_capability_version=0`, string(created.ID))
	if err != nil {
		return domain.AccessBinding{}, err
	}
	if tag.RowsAffected() != 1 {
		return domain.AccessBinding{}, kaname.ErrAuthorityClassificationChanged
	}
	return created, nil
}

func (w *capabilityBindingWriter) insertOrdinary(ctx context.Context, b domain.AccessBinding) (domain.AccessBinding, error) {
	var stamp pgtype.Timestamptz
	if err := w.tx.QueryRow(ctx, `SELECT kaname.authority_binding_insert_stamp_v3($1)`, string(b.ID)).Scan(&stamp); err != nil {
		return domain.AccessBinding{}, err
	}
	if !stamp.Valid {
		return w.WriterIface.Insert(ctx, b)
	}
	raw, ok := w.WriterIface.(*abWriter)
	if !ok {
		return domain.AccessBinding{}, kaname.ErrInvalidAuthorityFencePlan
	}
	return raw.insertAt(ctx, b, &stamp.Time)
}

var _ kaname.BindingCapabilityWriter = (*capabilityBindingWriter)(nil)

func (p *GrantPolicyWriters) RunBindingMetadataDecision(ctx context.Context, actor domain.Subject, request kaname.BindingMetadataDecision,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	return p.runBindingDecision(ctx, actor, domain.AccessBinding{ID: request.ID}, false, nil, &request, false, nil, apply)
}
func (p *GrantPolicyWriters) RunBindingAuthorizationDecision(ctx context.Context, actor domain.Subject, proposed domain.AccessBinding,
	create, delegated bool, tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	if delegated {
		if !create || actor.Type != domain.SubjectTypeServiceAccount {
			return iamerr.ErrPermissionDenied
		}
		captured := proposed.DelegationID
		return p.runBindingDecision(ctx, actor, proposed, true, &captured, nil, true, tuples, apply)
	}
	return p.runBindingDecision(ctx, actor, proposed, create, nil, nil, true, tuples, apply)
}

var _ kaname.BindingMetadataDecisionRunner = (*GrantPolicyWriters)(nil)
var _ kaname.BindingAuthorizationDecisionRunner = (*GrantPolicyWriters)(nil)

// Запрос несёт только поля существующего UC. Кортежи и origin выводит owner SQL
// из сохранённой роли и этих полей; caller не передаёт программу или reserved ID.
func prepareBindingSequenceProgram(ctx context.Context, w *authorityWriteTx, b domain.AccessBinding, actor domain.Subject, prepaid kaname.SourceReadCost,
	metadata *kaname.BindingMetadataDecision, create, checkOnly bool) error {
	mode, raw, err := bindingSequenceInput(b, actor, prepaid, metadata, create, checkOnly)
	if err != nil {
		return err
	}
	_, err = w.tx.Exec(ctx, `SELECT kaname.authority_binding_sequence_prepare_v3($1,$2::jsonb)`, mode, raw)
	return err
}

func bindingSequenceInput(b domain.AccessBinding, actor domain.Subject, prepaid kaname.SourceReadCost,
	metadata *kaname.BindingMetadataDecision, create, checkOnly bool) (string, []byte, error) {
	mode := "authorize"
	input := map[string]any{"id": string(b.ID)}
	if !checkOnly && create {
		mode = "create"
		target, err := relverdict.EncodeTarget(b.Target)
		if err != nil {
			return "", nil, err
		}
		labels, err := marshalLabels(b.Labels)
		if err != nil {
			return "", nil, err
		}
		normalized, err := domain.NormalizeSubjects(b.Subjects, "", "")
		if err != nil {
			return "", nil, err
		}
		subjects := make([]map[string]string, 0, len(normalized))
		for _, subject := range normalized {
			subjects = append(subjects, map[string]string{"type": string(subject.Type), "id": string(subject.ID)})
		}
		primary := normalized[0]
		input = map[string]any{
			"id": string(b.ID), "subject_type": string(primary.Type), "subject_id": string(primary.ID),
			"role_id": string(b.RoleID), "resource_type": string(b.ResourceType), "resource_id": b.ResourceID,
			"status": string(b.Status), "expires_at": b.ExpiresAt, "granted_by_user_id": string(b.GrantedByUserID),
			"revoked_at": b.RevokedAt, "revoked_by_user_id": b.RevokedByUserID, "scope": int16(b.Scope),
			"deletion_protection": b.DeletionProtection, "labels": json.RawMessage(labels),
			"target": json.RawMessage(target), "target_digest": b.Target.Digest(), "granted_relation": b.GrantedRelation,
			"is_system": b.System, "delegation_id": string(b.DelegationID), "subjects": subjects,
		}
		if len(b.AccessLabels) != 0 {
			accessLabels, err := marshalLabels(b.AccessLabels)
			if err != nil {
				return "", nil, err
			}
			input["access_labels"] = json.RawMessage(accessLabels)
			input["_access_label_actor"] = map[string]string{"type": string(actor.Type), "id": string(actor.ID)}
		}
	} else if checkOnly && create && prepaid.Rows > 0 {
		input["role_id"] = string(b.RoleID)
		input["resource_type"] = string(b.ResourceType)
		input["resource_id"] = b.ResourceID
	} else if !checkOnly {
		if metadata == nil || metadata.ID != b.ID {
			return "", nil, kaname.ErrInvalidAuthorityFencePlan
		}
		mode = "metadata"
		if metadata.ApplyDeletionProtection {
			input["deletion_protection"] = metadata.DeletionProtection
		}
		if metadata.ApplyLabels {
			mode = "metadata_labels"
			labels, err := marshalLabels(metadata.Labels)
			if err != nil {
				return "", nil, err
			}
			input["labels"] = json.RawMessage(labels)
		}
	}
	if prepaid.Rows > 0 {
		input["_access_label_prepaid"] = map[string]int{"rows": prepaid.Rows, "reads": prepaid.Reads}
		input["_access_label_actor"] = map[string]string{"type": string(actor.Type), "id": string(actor.ID)}
	}
	raw, err := json.Marshal(input)
	return mode, raw, err
}

// The scope and role slots still identify the failed reference if a direct
// call arrived without a valid primary subject.
func bindingCreateConflictHint(b domain.AccessBinding) string {
	var subjectID domain.SubjectID
	if len(b.Subjects) > 0 && b.Subjects[0].Validate() == nil {
		subjectID = b.Subjects[0].ID
	}
	return fmt.Sprintf("%s|%s:%s|%s", subjectID, b.ResourceType, b.ResourceID, b.RoleID)
}

// Для apply получаем правила той же строкой, которая удерживает роль.
// Обычные привязки сохраняют прежний lock-only запрос. SQL compiler отдельно
// проверяет фактический объём перед чтением определений.
func holdBindingRoleForPreparation(ctx context.Context, w *authorityWriteTx, role domain.Role, create, write bool) (kaname.SourceReadCost, error) {
	var cost kaname.SourceReadCost
	var observedApply bool
	if create {
		_, caps, err := domain.SplitGrantCapabilityRules(role.Rules)
		if err != nil {
			return cost, err
		}
		observedApply = slices.ContainsFunc(caps, func(cap domain.GrantCapabilityRule) bool {
			return cap.Kind == domain.GrantCapabilityApplyAccessLabel
		})
	}
	if !observedApply {
		_, err := w.tx.Exec(ctx, `SELECT id FROM kaname.roles WHERE id=$1 FOR SHARE`, string(role.ID))
		return cost, err
	}
	if w.producerBudget == nil || !w.policyGuards["role:"+string(role.ID)] {
		return cost, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(w.producerBudget, 1, 1); err != nil {
		return cost, err
	}
	var raw []byte
	if err := w.tx.QueryRow(ctx, `SELECT rules FROM kaname.roles WHERE id=$1 FOR SHARE`, string(role.ID)).Scan(&raw); err != nil {
		return cost, err
	}
	rules, err := domain.DecodeRules(raw)
	if err != nil {
		return cost, err
	}
	_, caps, err := domain.SplitGrantCapabilityRules(rules)
	if err != nil {
		return cost, err
	}
	definitions := make(map[domain.AccessLabelDefinitionID]struct{})
	pairs := 0
	for _, cap := range caps {
		if cap.Kind == domain.GrantCapabilityApplyAccessLabel {
			pairs++
			definitions[cap.DefinitionID] = struct{}{}
		}
	}
	if pairs == 0 {
		return cost, nil
	}
	if pairs > 16384 || len(definitions) > 2048 {
		return cost, kaname.ErrSourceReadLimit
	}
	cost = kaname.SourceReadCost{Rows: pairs + 2*len(definitions), Reads: 2 + len(definitions)}
	if write {
		// The owner prepares one point per exact definition and the root compares the entire set.
		cost.Rows += 16 + 4*len(definitions)
		cost.Reads += 16
	}
	return cost, chargeNativePolicyBudget(w.producerBudget, cost.Rows, cost.Reads)
}
