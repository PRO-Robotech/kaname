// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	nestedReaderAfterRole = "registry.team_reader_after"
	nestedEditorRole      = "registry.metadata_editor"
)

func TestAccessLabelsNestedReaderTransferTwoNativeReplicas(t *testing.T) {
	editorRole := map[string]any{
		"id": nestedEditorRole, "description": "Изменение метаданных выбранного реестра",
		"tier": map[string]string{"tierType": "iam.cluster", "tierId": "cluster_root"},
		"rules": []any{map[string]any{
			"module": "registry", "resources": []string{"registries"}, "classes": []string{"update"},
		}},
	}
	s, roles := startNestedReplicaScene(t, 1, "nested-native-transfer", false,
		nestedManifestReaderRole(nestedReaderRole, "before"),
		nestedManifestReaderRole(nestedReaderAfterRole, "after"), editorRole)
	require.Len(t, s.controls, 2)
	require.Len(t, s.subjects, 1)
	old, next, editor := s.controls[0], s.controls[1], s.subjects[0]
	require.NotEqual(t, old, next)
	require.NotContains(t, s.controls, editor)
	require.NotEqual(t, roles[nestedReaderRole], roles[nestedReaderAfterRole])
	oldBinding := s.grant(t, roles[nestedReaderRole], []string{old})
	newBinding := s.grant(t, roles[nestedReaderAfterRole], []string{next})
	editorBinding := s.grant(t, roles[nestedEditorRole], []string{editor})

	ctx := s.f.given.ctx
	operator := s.f.operator.Bearer()
	operatorSubject, oldSubject, newSubject := "user:"+s.f.operator.UserID(), "user:"+old, "user:"+next
	s.awaitTransferBindings(t, old, next, editor, oldBinding, newBinding, editorBinding)
	editorChecks := s.requireTransferEditor(t, ctx, editor, editorBinding, roles[nestedEditorRole])

	baseline := s.readTransferCohort(t, ctx, oldSubject, newSubject, time.Time{})
	baseline.requireSettled(t, true, false, []string{operatorSubject, oldSubject})
	bindingIDs := []string{oldBinding, newBinding, editorBinding}
	beforeEffects := s.transferPersistedEffects(t, ctx, bindingIDs)
	require.Positive(t, beforeEffects.audits, "исходная штатная запись меток оставила аудит")
	require.Positive(t, beforeEffects.reconcile, "исходная штатная запись меток поставила пересчёт")

	patch := map[string]any{"updateMask": "accessLabels", "accessLabels": map[string]string{"team": "after"}}
	var refused struct {
		Code    int
		Message string
	}
	code, err := s.writer.wire.JSON(ctx, http.MethodPatch, s.metadataPath(), s.readerBearer, patch, &refused)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, code)
	require.Equal(t, int(codes.PermissionDenied), refused.Code)
	// Контракт может остановиться на Grant для нового получателя до проверки Apply.
	switch refused.Message {
	case "Grant authority denied", "Access label apply authority denied":
	default:
		t.Fatal("PATCH редактора отклонён вне проверки Grant/Apply")
	}
	s.assertMetadata(t, "before")
	afterRefusal := s.readTransferCohort(t, ctx, oldSubject, newSubject, time.Time{})
	afterRefusal.requireSettled(t, true, false, baseline.Subjects)
	afterEffects := s.transferPersistedEffects(t, ctx, bindingIDs)
	require.True(t, beforeEffects.metadata == afterEffects.metadata, "отказ изменил строку или версию метаданных")
	require.True(t, beforeEffects.sources == afterEffects.sources, "отказ изменил роль, привязку или журнал её проекции")
	require.True(t, beforeEffects.facts == afterEffects.facts, "отказ изменил физические факты или поколение пересчёта")
	require.Equal(t, beforeEffects.audits, afterEffects.audits, "отказ оставил аудит успешного изменения")
	require.Equal(t, beforeEffects.reconcile, afterEffects.reconcile, "отказ поставил новый пересчёт")

	var written struct {
		installruntime.Operation
		Code int
	}
	code, err = s.writer.wire.JSON(ctx, http.MethodPatch, s.metadataPath(), operator, patch, &written)
	ack := time.Now()
	if err != nil || code != http.StatusOK {
		recordNativeAccessLabelMutationFailure(t, s.f, "nested-reader-transfer", written.ID)
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, "PATCH владельца, код gRPC %d", written.Code)
	require.NotEmpty(t, written.ID)
	require.True(t, written.Done)
	require.Nil(t, written.Error)

	// The first reads on B follow the writer's ACK, even if its projection is still pending.
	readCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	first := s.readTransferCohort(t, readCtx, oldSubject, newSubject, ack)
	var observed installruntime.Operation
	code, err = s.reader.wire.JSON(readCtx, http.MethodGet, "/operations/"+url.PathEscape(written.ID), operator, nil, &observed)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, written.ID, observed.ID)
	require.True(t, observed.Done)
	require.Nil(t, observed.Error)
	require.NotEmpty(t, observed.Response)
	require.NotEmpty(t, written.Response)
	require.JSONEq(t, string(written.Response), string(observed.Response))

	final := first
	for !final.settledAfterTransfer(newSubject) {
		select {
		case <-readCtx.Done():
			t.Fatal("Check и все страницы ListSubjects не подтвердили смену получателей после ACK")
		case <-time.After(50 * time.Millisecond):
		}
		final = s.readTransferCohort(t, readCtx, oldSubject, newSubject, ack)
	}
	final.requireSettled(t, false, true, []string{operatorSubject, newSubject})
	s.assertMetadata(t, "after")
	s.processes(t)
	s.writeObservation(t, "access-label-nested-transfer-observations.json", map[string]any{
		"scenario": "access-label-nested-reader-transfer", "schema_version": 1,
		"old_role": roles[nestedReaderRole], "new_role": roles[nestedReaderAfterRole], "editor_role": roles[nestedEditorRole],
		"old_binding": oldBinding, "new_binding": newBinding, "editor_binding": editorBinding,
		"editor_checks": editorChecks, "editor_patch_http_status": http.StatusForbidden,
		"editor_patch_grpc_code": refused.Code, "editor_patch_refusal": refused.Message,
		"editor_effects_unchanged": true, "cohort_observer": "registry_owner",
		"operation": observed.ID, "baseline": baseline, "after_refusal": afterRefusal,
		"first_after_ack": first, "settled_after_ack": final,
	})
}

func (s *nestedReplicaScene) awaitTransferBindings(t *testing.T, old, next, editor, oldBinding, newBinding, editorBinding string) {
	t.Helper()
	ctx := s.f.given.ctx
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		poll, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var ready bool
		require.NoError(c, s.f.given.pool.QueryRow(poll, `SELECT
 (SELECT count(*) FROM ONLY kaname.access_bindings b
  JOIN ONLY kaname.access_binding_subjects a ON (a.binding_id,a.resource_type,a.resource_id)=(b.id,b.resource_type,b.resource_id)
  WHERE (b.id,a.subject_id) IN (($1,$4),($2,$5),($3,$6)) AND a.subject_type='user'
   AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.expires_at IS NULL)=3
 AND EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
  WHERE binding_id=$1 AND member_object_type='registry.repositories' AND member_object_id=$7
   AND relation='v_get' AND fga_user='user:'||$4)
 AND EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
  WHERE binding_id=$3 AND member_object_type='registry.registries' AND member_object_id=$8
   AND relation='v_update' AND fga_user='user:'||$6)
 AND EXISTS(SELECT FROM ONLY kaname.relation_fact
  WHERE (object_type,object_id,relation,subject)=('registry_repository',$7,'viewer','user:'||$4))
 AND EXISTS(SELECT FROM ONLY kaname.relation_fact
  WHERE (object_type,object_id,relation,subject)=('registry_registry',$8,'editor','user:'||$6))
 AND NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
  WHERE root_type='registry.registries' AND root_id=$8)`, oldBinding, newBinding, editorBinding, old, next, editor, s.repository, s.registry).Scan(&ready))
		require.True(c, ready)
	}, 45*time.Second, 50*time.Millisecond, "нужны две действующие привязки читателей и проекции исходного чтения и редактора")
}

type nestedTransferEffects struct {
	metadata, sources, facts string
	audits, reconcile        int
}

// One owner read observes the persisted rows together. Background
// reconciliation can refresh the verification timestamp of the same member,
// and delivery can update bookkeeping on an existing outbox row.
func (s *nestedReplicaScene) transferPersistedEffects(t *testing.T, ctx context.Context, bindingIDs []string) nestedTransferEffects {
	t.Helper()
	var out nestedTransferEffects
	err := s.f.given.pool.QueryRow(ctx, `WITH scene_bindings AS (
 SELECT b.id,b.role_id,jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b)) AS state
 FROM ONLY kaname.access_bindings b WHERE b.id=ANY($3::text[])
)
SELECT jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m))::text,
 jsonb_build_object(
  'bindings',(SELECT jsonb_agg(b.state ORDER BY b.id) FROM scene_bindings b),
  'roles',(SELECT jsonb_agg(jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r)) ORDER BY r.id)
   FROM ONLY kaname.roles r WHERE r.id IN (SELECT role_id FROM scene_bindings)),
  'subjects',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a))
   FROM ONLY kaname.access_binding_subjects a WHERE a.binding_id=ANY($3::text[])),
  'members',(SELECT jsonb_agg(to_jsonb(a)-'updated_at' ORDER BY a.binding_id,a.role_id,a.rule_fp,a.object_type,a.object_id)
   FROM ONLY kaname.access_binding_target_members a WHERE a.binding_id=ANY($3::text[])),
  'outputs',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a))
   FROM ONLY kaname.access_binding_emitted_tuples a WHERE a.binding_id=ANY($3::text[])))::text,
 jsonb_build_object(
  'facts',(SELECT jsonb_agg(jsonb_build_array(f.xmin::text,f.ctid::text,to_jsonb(f)) ORDER BY to_jsonb(f))
   FROM ONLY kaname.relation_fact f WHERE (f.object_type,f.object_id) IN (('registry_registry',$1),('registry_repository',$2))),
  'dirty_root',(SELECT to_jsonb(d) FROM ONLY kaname.authority_access_label_dirty_root d
   WHERE (d.root_type,d.root_id)=('registry.registries',$1)),
  'dirty_facts',(SELECT jsonb_agg(to_jsonb(d) ORDER BY to_jsonb(d)) FROM ONLY kaname.authority_access_label_dirty_fact d
   WHERE (d.root_type,d.root_id)=('registry.registries',$1)))::text,
 (SELECT count(*) FROM ONLY kaname.audit_outbox
  WHERE event_type IN ('iam.resource_metadata.labels_updated','iam.resource_metadata.access_labels_updated')
   AND (event_payload->>'resource_type',event_payload->>'resource_id') IN (('registry.registries',$1),('registry.repositories',$2))),
 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
  WHERE event_type='mirror.upsert' AND (object_type,object_id) IN (('registry.registries',$1),('registry.repositories',$2)))
FROM ONLY kaname.resource_mirror m WHERE (m.object_type,m.object_id)=('registry.registries',$1)`,
		s.registry, s.repository, bindingIDs).Scan(&out.metadata, &out.sources, &out.facts, &out.audits, &out.reconcile)
	require.True(t, err == nil, "не удалось прочитать сохранённые эффекты для Registry")
	return out
}

func (s *nestedReplicaScene) requireTransferEditor(t *testing.T, ctx context.Context, editor, binding, role string) map[string]nestedCheck {
	t.Helper()
	requireNativeAuthority(t, s.f.given, "user", editor, 0)
	// seedPerson gives the actor an original account. Startup backfills its owner
	// binding before the scene grants access to the Registry in a different account.
	var held, registryGrant, originalOwner int
	var projectedVerbs []string
	var sceneScope, extraAuthority bool
	err := s.f.given.pool.QueryRow(ctx, `WITH held AS (
 SELECT b.* FROM ONLY kaname.access_bindings b
 WHERE b.status='ACTIVE' AND b.revoked_at IS NULL
  AND ((b.subject_type,b.subject_id)=('user',$1) OR EXISTS(
   SELECT FROM ONLY kaname.access_binding_subjects a
   WHERE (a.binding_id,a.resource_type,a.resource_id)=(b.id,b.resource_type,b.resource_id)
    AND (a.subject_type,a.subject_id)=('user',$1)))
)
SELECT
 count(*),
 count(*) FILTER (WHERE (b.id,b.role_id,b.resource_type,b.resource_id,b.scope)=($3,$2,'account',$4,$8)
  AND b.expires_at IS NULL AND b.narrowed_at IS NULL
  AND b.target=jsonb_build_object('resources',jsonb_build_array(jsonb_build_object('type','registry.registries','id',$5::text)))),
 count(*) FILTER (WHERE b.id<>$3 AND (b.subject_type,b.subject_id)=('user',$1)
  AND (b.role_id,b.resource_type,b.scope)=($7,'account',$8) AND b.resource_id<>$4
  AND b.granted_by_user_id='system' AND b.deletion_protection AND b.expires_at IS NULL AND b.narrowed_at IS NULL
  AND b.target='{"allInScope":true}'::jsonb
  AND EXISTS(SELECT FROM ONLY kaname.users u JOIN ONLY kaname.accounts a ON a.id=u.account_id
   WHERE u.id=$1 AND a.owner_user_id=u.id AND a.id=b.resource_id)
  AND NOT EXISTS(SELECT FROM kaname.resource_scope_edge e
   WHERE (e.parent_type,e.parent_id)=('account',b.resource_id)
    AND (e.object_type,e.object_id) IN (('registry_registry',$5),('registry_repository',$6)))
  AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e
   WHERE e.binding_id=b.id AND e.object IN ('registry_registry:'||$5,'registry_repository:'||$6))),
 (SELECT count(*)=2 FROM ONLY kaname.resource_mirror m WHERE m.parent_account_id=$4
   AND (m.object_type,m.object_id) IN (('registry.registries',$5),('registry.repositories',$6))),
 ARRAY(SELECT object_type||'.'||verb FROM ONLY kaname.role_verb WHERE role_id=$2),
 EXISTS(SELECT FROM ONLY kaname.group_members WHERE (member_type,member_id)=('user',$1))
 OR EXISTS(SELECT FROM ONLY kaname.authority_role_access_label_rule WHERE role_id=$2)
 OR EXISTS(SELECT FROM ONLY kaname.role_create_binding_rule WHERE role_id=$2)
 OR EXISTS(SELECT FROM ONLY kaname.role_bind_role_rule WHERE role_id=$2)
FROM held b`,
		editor, role, binding, s.account, s.registry, s.repository, domain.OwnerRoleID, int16(domain.ScopeAccount)).
		Scan(&held, &registryGrant, &originalOwner, &sceneScope, &projectedVerbs, &extraAuthority)
	require.True(t, err == nil, "не удалось проверить состав и области выдач редактора")
	require.True(t, sceneScope, "реестр и репозиторий должны принадлежать аккаунту сценария")
	require.Equal(t, 1, registryGrant, "нужна точная пообъектная выдача редактору")
	require.Equal(t, 1, originalOwner, "нужна ровно одна штатная выдача владельцу исходного аккаунта вне Registry")
	require.Equal(t, registryGrant+originalOwner, held, "найдена лишняя действующая выдача редактору")
	require.Equal(t, []string{"registry.registries.update"}, projectedVerbs)
	require.False(t, extraAuthority)

	parent := map[string]string{"type": "registry_registry", "id": s.registry}
	update := s.transferCheck(t, ctx, parent, "registry.registries.update", "v_update", "user:"+editor, s.readerBearer, time.Time{})
	require.True(t, update.Allowed)
	admin := s.transferCheck(t, ctx, parent, "registry.registries.update", "admin", "user:"+editor, s.readerBearer, time.Time{})
	require.False(t, admin.Allowed)
	return map[string]nestedCheck{"v_update": update, "admin": admin}
}

type nestedTransferCohort struct {
	Old      []nestedCheck             `json:"old_reader"`
	New      []nestedCheck             `json:"new_reader"`
	Pages    []int                     `json:"list_page_statuses"`
	Subjects []string                  `json:"subjects"`
	Complete bool                      `json:"list_complete"`
	ListTime nativeAccessLabelReadTime `json:"list_time"`
}

func (c nestedTransferCohort) requireSettled(t *testing.T, old, next bool, subjects []string) {
	t.Helper()
	for _, check := range c.Old {
		require.Equal(t, http.StatusOK, check.Status)
		require.Equal(t, old, check.Allowed)
	}
	for _, check := range c.New {
		require.Equal(t, http.StatusOK, check.Status)
		require.Equal(t, next, check.Allowed)
	}
	require.True(t, c.Complete)
	require.GreaterOrEqual(t, len(c.Pages), 2)
	require.ElementsMatch(t, subjects, c.Subjects)
}

func (c nestedTransferCohort) settledAfterTransfer(next string) bool {
	return c.Complete && slices.Contains(c.Subjects, next) &&
		!slices.ContainsFunc(c.Old, func(check nestedCheck) bool { return check.Status != http.StatusOK }) &&
		!slices.ContainsFunc(c.New, func(check nestedCheck) bool { return check.Status != http.StatusOK || !check.Allowed })
}

func (s *nestedReplicaScene) readTransferCohort(t *testing.T, ctx context.Context, old, next string, ack time.Time) nestedTransferCohort {
	t.Helper()
	const action = "registry.repositories.get"
	resource := map[string]string{"type": "registry_repository", "id": s.repository}
	operator := s.f.operator.Bearer()
	operatorSubject := "user:" + s.f.operator.UserID()
	var result nestedTransferCohort
	for _, relation := range []string{"", "v_get"} {
		check := s.transferCheck(t, ctx, resource, action, relation, old, operator, ack)
		if !ack.IsZero() {
			require.False(t, check.Allowed, "Check вернул отозванное право после ACK, отношение %q", relation)
		}
		result.Old = append(result.Old, check)
		result.New = append(result.New, s.transferCheck(t, ctx, resource, action, relation, next, operator, ack))
	}
	seen, tokens := map[string]bool{}, map[string]bool{}
	start := time.Now()
	for token := ""; ; {
		require.False(t, tokens[token], "ListSubjects повторил токен страницы")
		tokens[token] = true
		req := map[string]any{"resource": resource, "action": action, "subjectTypeFilter": "user", "pageSize": 1, "pageToken": token}
		var page struct {
			Subjects      []string
			NextPageToken string
			Code          int
		}
		code, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:listSubjects", operator, req, &page)
		require.NoError(t, err)
		result.Pages = append(result.Pages, code)
		if !ack.IsZero() && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), page.Code)
			require.Empty(t, page.Subjects)
			require.Empty(t, page.NextPageToken)
			break
		}
		require.Equal(t, http.StatusOK, code)
		require.LessOrEqual(t, len(page.Subjects), 1)
		for _, subject := range page.Subjects {
			require.False(t, seen[subject], "ListSubjects повторил субъекта")
			if !ack.IsZero() {
				require.NotEqual(t, old, subject, "успешная страница ListSubjects вернула отозванное право после ACK")
				require.Contains(t, []string{operatorSubject, next}, subject, "ListSubjects вернул неожиданного держателя после ACK")
			}
			seen[subject] = true
			result.Subjects = append(result.Subjects, subject)
		}
		token = page.NextPageToken
		if token == "" {
			result.Complete = true
			if !ack.IsZero() {
				require.Contains(t, result.Subjects, operatorSubject, "ListSubjects потерял независимое право владельца")
			}
			break
		}
	}
	result.ListTime = measureAccessLabelRead(start, time.Now(), ack)
	return result
}

func (s *nestedReplicaScene) transferCheck(t *testing.T, ctx context.Context, resource map[string]string, action, relation, subject, bearer string, ack time.Time) nestedCheck {
	t.Helper()
	req := map[string]any{"subject": subject, "resource": resource, "action": action}
	if relation != "" {
		req["requiredRelation"] = relation
	}
	var response struct {
		Allowed bool
		Code    int
	}
	start := time.Now()
	code, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", bearer, req, &response)
	result := nestedCheck{Status: code, Allowed: response.Allowed, Time: measureAccessLabelRead(start, time.Now(), ack)}
	require.NoError(t, err)
	if !ack.IsZero() && code == http.StatusServiceUnavailable {
		require.Equal(t, int(codes.Unavailable), response.Code)
		require.False(t, response.Allowed)
		return result
	}
	require.Equal(t, http.StatusOK, code, "Check(%s), отношение %q", action, relation)
	return result
}
