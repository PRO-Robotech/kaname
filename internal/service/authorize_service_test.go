// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// authorize_service_test.go — unit tests for AuthorizeService.
package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// mockRelations — minimal Authorizer for unit tests.
//
// ПОВЕРХНОСТЬ СУЗИЛАСЬ ВМЕСТЕ С ПОРТОМ. Дублёр отвечал на вопросы чужого
// хранилища кортежей: перечисление объектов, разворот графа, чтение кортежей
// фильтром. Ни одного из них у решающей стороны больше нет — остались четыре
// вопроса, которые задают РЕШЕНИЮ: вердикт, кто держит отношение, из чего право
// складывается и какие отношения субъект уже держит на объекте.
//
// Дублёр обязан отвечать РОВНО на них: лишний метод здесь означал бы, что проба
// держит поверхность, которой у настоящего нет, и снятие следующего метода порта
// прошло бы мимо неё молча.
//
// The counters and captures are mutex-guarded because BatchCheck resolves its
// items concurrently: a fixture that is only safe for a sequential caller cannot
// stand in for a store the production code calls from several goroutines, and
// under -race it reports the FIXTURE's unsafety as if it were the subject's.
// Recording sites take the lock; tests read the fields after the call under test
// has returned, which is ordered by that return, so no read site needs changing.
//
// Deliberately NOT extended to scClusterChecker (authorize_shortcircuit_test.go):
// its counter is serialised by clusterAdminMemo's single-flight, so leaving it
// unguarded makes -race the detector for that single-flight being lost — a
// regression that would otherwise only show up as a quiet extra super-gate
// question per item.
type mockRelations struct {
	mu sync.Mutex

	checkResp    bool
	checkErr     error
	checkCalls   int
	subjectsResp []string
	subjectsNext string
	subjectsErr  error
	sourcesResp  []string
	sourcesErr   error
	// directResp — отношения, которые субъект УЖЕ держит на объекте; из них
	// собирается хвост текста отказа. Прежде на этот вопрос отвечало чтение
	// кортежей у движка; читатель и единица те же, источник другой.
	directResp []string
	directErr  error
	// lastCondCtx — captures the condition-context the last Check passed to the
	// relation store, so a test can assert the server sanitised it (no forged
	// principal/connection attributes; server-forced current_time / trusted acr).
	lastCondCtx map[string]any
	// lastRelation — отношение последнего вопроса к хранилищу: проба вывода
	// отношения (kaname#994) утверждает, ЧТО спросили, а не только ответ.
	lastRelation string
}

func (m *mockRelations) CheckWithContext(ctx context.Context, subject, relation, object string, condCtx map[string]any) (bool, error) {
	m.mu.Lock()
	m.checkCalls++
	m.lastCondCtx = condCtx
	m.lastRelation = relation
	m.mu.Unlock()
	return m.checkResp, m.checkErr
}
func (m *mockRelations) ListSubjects(ctx context.Context, objectType, objectID, relation string, pageSize int, pageToken string) ([]string, string, error) {
	return m.subjectsResp, m.subjectsNext, m.subjectsErr
}
func (m *mockRelations) Sources(ctx context.Context, objectType, objectID, relation string) ([]string, error) {
	return m.sourcesResp, m.sourcesErr
}
func (m *mockRelations) DirectRelations(ctx context.Context, subject, objectType, objectID string, limit int) ([]string, error) {
	return m.directResp, m.directErr
}

// Здесь стояло ещё одно утверждение — что ответ эхом возвращает идентификатор
// версии модели прав. Утверждать его нечем и не о чем: версия принадлежала
// внешнему движку, и снято всё — поле контракта, поле результата и настройка, из
// которой значение бралось. Закреплять пробой то, чего никто не пишет и не
// читает, значило бы приколотить мёртвое поле.
func TestAuthorize_Check_AllowsWhenTheRelationStoreAllows(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: true},
	})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:          "user:usr_alice",
		Resource:         ResourceRef{Type: "vpc_network", ID: "vpcn_x"},
		Action:           "vpc.networks.list",
		RequiredRelation: "viewer",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !res.Allowed {
		t.Fatalf("expected allowed; deny=%v", res.DenyReasons)
	}
}

// TestAuthorize_Check_DeniesNoPath — caller has NO direct relations
// on the object → deny_reason states subject lacks the needed relation +
// reports "no direct relations granted". (Previously a flat "no path" string;
// rich-deny format ships in item-4 / KAC-WhoAmI.)
func TestAuthorize_Check_DeniesNoPath(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: false /* no directResp -> no relations */},
	})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:          "user:usr_bob",
		Resource:         ResourceRef{Type: "vpc_network", ID: "vpcn_y"},
		Action:           "vpc.networks.delete",
		RequiredRelation: "admin",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected denied")
	}
	if len(res.DenyReasons) == 0 {
		t.Fatalf("expected at least one deny_reason; got empty")
	}
	got := res.DenyReasons[0]
	// Rich format must include subject, target relation, object, action,
	// and the "no direct relations granted" tail.
	for _, want := range []string{
		"user:usr_bob",
		"admin", // отношение, названное явно (RequiredRelation)
		"vpc_network:vpcn_y",
		"vpc.networks.delete",
		"no direct relations granted",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("deny_reason missing %q; got %q", want, got)
		}
	}
}

// TestAuthorize_Check_RichDenyIncludesCurrentRelations — caller has `viewer`
// but needs `admin` (delete verb). Rich deny_reason must enumerate the
// existing relations so the UI can surface "you have viewer; need admin".
func TestAuthorize_Check_RichDenyIncludesCurrentRelations(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{
			checkResp: false,
			// Отношения, которые субъект уже держит на объекте. Дедупликация —
			// свойство ОТВЕЧАЮЩЕЙ стороны (`DirectRelations` отдаёт множество
			// имён), поэтому дублировать их здесь нечего: прежняя редакция
			// подавала два одинаковых кортежа и проверяла, что переходник их
			// схлопнет, — переходника больше нет.
			directResp: []string{"viewer", "member"},
		},
	})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:          "user:usr_alice",
		Resource:         ResourceRef{Type: "vpc_network", ID: "vpcn_x"},
		Action:           "vpc.networks.delete",
		RequiredRelation: "admin",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected denied")
	}
	got := res.DenyReasons[0]
	for _, want := range []string{
		"user:usr_alice",
		`lacks relation "admin"`,
		"vpc_network:vpcn_x",
		"vpc.networks.delete",
		"current direct relations:",
		"viewer",
		"member",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("deny_reason missing %q; got %q", want, got)
		}
	}
	// "no direct relations granted" MUST NOT appear when relations exist.
	if strings.Contains(got, "no direct relations granted") {
		t.Errorf("unexpected fallback tail in rich deny: %q", got)
	}
}

// TestAuthorize_Check_RichDenyDirectRelationsFailureFallsBackCleanly — когда
// вопрос «а что у субъекта уже есть» не отвечен, отказ остаётся отказом, а хвост
// текста сваливается на "no direct relations granted".
//
// Это ДИАГНОСТИКА, и она не вправе испортить ответ: решение уже принято. Прежде
// на этот вопрос отвечало чтение кортежей у внешнего движка, теперь — своя
// таблица; свойство от смены источника не изменилось, и именно поэтому проба
// осталась, сменив только то, чей отказ она подставляет.
func TestAuthorize_Check_RichDenyDirectRelationsFailureFallsBackCleanly(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{
			checkResp: false,
			directErr: errors.New("read timeout"),
		},
	})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:          "user:usr_charlie",
		Resource:         ResourceRef{Type: "account", ID: "acc_xyz"},
		Action:           "iam.accounts.update",
		RequiredRelation: "editor",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected denied")
	}
	got := res.DenyReasons[0]
	if !strings.Contains(got, "no direct relations granted") {
		t.Errorf("expected fallback tail; got %q", got)
	}
}

// TestAuthorize_CheckRelation_RichDenyAlso — gateway / internal path
// (CheckRelation) also returns rich deny_reasons (no action segment).
func TestAuthorize_CheckRelation_RichDenyAlso(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{
			checkResp:  false,
			directResp: []string{"viewer"},
		},
	})
	res, err := svc.CheckRelation(context.Background(), CheckRelationRequest{
		Subject:  "user:usr_dave",
		Relation: "system_admin",
		Object:   "cluster:cluster_root",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected denied")
	}
	got := res.DenyReasons[0]
	for _, want := range []string{
		"user:usr_dave",
		`lacks relation "system_admin"`,
		"cluster:cluster_root",
		"current direct relations:",
		"viewer",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("deny_reason missing %q; got %q", want, got)
		}
	}
	// No action available on CheckRelation — action segment must NOT appear.
	if strings.Contains(got, "(action") {
		t.Errorf("unexpected action segment in CheckRelation deny: %q", got)
	}
}

type closedAccountDecisions struct{ err error }

func (d closedAccountDecisions) WithAccountDecisions(_ context.Context, _ []ResourceRef, read func(DecisionReader, time.Time, []bool) error) error {
	if d.err != nil {
		return d.err
	}
	return read(struct{ DecisionReader }{}, time.Unix(100, 0), []bool{false})
}

type batchAuthorityDecisions struct{ reader DecisionReader }

func (d batchAuthorityDecisions) WithAccountDecisions(_ context.Context, targets []ResourceRef, read func(DecisionReader, time.Time, []bool) error) error {
	active := make([]bool, len(targets))
	for i := range active {
		active[i] = true
	}
	// This reader can lend its snapshot to the gate. A verdict must wait
	// until every authorized question has passed the gate.
	return read(d.reader, time.Unix(100, 0), active)
}

func TestAuthorizeBatchChecksCallerAuthorityBeforeVerdicts(t *testing.T) {
	checks := []CheckRequest{
		{Subject: "user:usr_a", Resource: ResourceRef{Type: "project", ID: "prj_a"}, Action: "iam.projects.get", RequiredRelation: "v_get"},
		{Subject: "user:usr_a", Resource: ResourceRef{Type: "account", ID: "acc_b"}, Action: "iam.accounts.get", RequiredRelation: "v_get"},
	}
	var seen []ResourceRef
	ctx := WithCheckCallerAuthority(t.Context(), "", func(_ context.Context, _ authzguard.RelationChecker, req CheckRequest, _ bool) error {
		seen = append(seen, req.Resource)
		if req.Resource == checks[1].Resource {
			return iamerr.ErrPermissionDenied
		}
		return nil
	})
	svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: struct{ DecisionReader }{}}})
	results, err := svc.BatchCheck(ctx, checks)
	if !errors.Is(err, iamerr.ErrPermissionDenied) || results != nil {
		t.Fatalf("expected the last caller authority check to stop the batch, got %v, %v", results, err)
	}
	if len(seen) != 2 || seen[0] != checks[0].Resource || seen[1] != checks[1].Resource {
		t.Fatalf("caller authority checks in input order: got %v", seen)
	}
}

type batchAnchorReader struct {
	DecisionReader
	check func(subject, relation, object string) (bool, error)
}

func (r batchAnchorReader) TargetScope(target ResourceRef) TargetScope {
	if target.Type == "project" && target.ID == "prj_anchor" {
		return TargetScope{Kind: TargetScopeAccount, AccountID: "acc_anchor", Active: true}
	}
	return TargetScope{}
}

func (r batchAnchorReader) Check(_ context.Context, subject, relation, object string) (bool, error) {
	return r.check(subject, relation, object)
}

func TestAuthorizeBatchChecksEmptyProjectAnchorForNamedCaller(t *testing.T) {
	caller := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: "sva_actor"})
	ctx := WithCheckCallerAuthority(caller, "prj_anchor", nil)
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{name: "viewer"},
		{name: "unavailable", err: errors.New("relation reader failed"), want: iamerr.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			reader := batchAnchorReader{check: func(subject, relation, object string) (bool, error) {
				calls++
				if subject != "service_account:sva_actor" || relation != "viewer" || object != "project:prj_anchor" {
					t.Fatalf("unexpected anchor question %q %q %q", subject, relation, object)
				}
				return tc.err == nil, tc.err
			}}
			svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: batchAuthorityDecisions{reader: reader}})
			out, err := svc.BatchCheck(ctx, nil)
			if !errors.Is(err, tc.want) || len(out) != 0 || calls != 1 {
				t.Fatalf("got %v, %v, and %d anchor questions", out, err, calls)
			}
			if _, err := svc.BatchCheck(WithCheckCallerAuthority(t.Context(), "prj_anchor", nil), nil); err != nil || calls != 1 {
				t.Fatalf("unnamed empty batch got %v and %d total anchor questions", err, calls)
			}
		})
	}
}

func TestAuthorize_CheckRelation_ScopeGrantDenyReason(t *testing.T) {
	const scopeGrant = "scope_grant:account|acc_a|compute_instance"
	for _, tc := range []struct {
		name, subject, relation, object, reason string
		scopeErr                                error
	}{
		{
			name: "retired scope grant", subject: "user:usr_bob", relation: "v_delete", object: scopeGrant,
			reason: `subject user:usr_bob lacks relation "v_delete" on scope_grant:account|acc_a|compute_instance; no direct relations granted`,
		},
		{name: "anonymous", subject: domain.SpeakerAnonymous, relation: "v_delete", object: scopeGrant},
		{name: "suspended account project", subject: "user:usr_bob", relation: "v_get", object: "project:prj_a"},
		{name: "primary unavailable", subject: "user:usr_bob", relation: "v_delete", object: scopeGrant, scopeErr: iamerr.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewAuthorizeService(AuthorizeServiceConfig{AccountDecisions: closedAccountDecisions{err: tc.scopeErr}})
			got, err := svc.CheckRelation(t.Context(), CheckRelationRequest{Subject: tc.subject, Relation: tc.relation, Object: tc.object})
			if !errors.Is(err, tc.scopeErr) {
				t.Fatalf("got error %v, want %v", err, tc.scopeErr)
			}
			if tc.scopeErr != nil {
				return
			}
			if got == nil || got.Allowed || strings.Join(got.DenyReasons, "; ") != tc.reason {
				t.Fatalf("got %+v, want allowed=false reason=%q", got, tc.reason)
			}
		})
	}
}

func TestAuthorize_Check_InvalidArgumentMissingSubject(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{},
	})
	_, err := svc.Check(context.Background(), CheckRequest{
		Resource: ResourceRef{Type: "x", ID: "y"},
		Action:   "x.x.x",
	})
	if err == nil || !strings.HasPrefix(err.Error(), "Illegal argument") {
		t.Errorf("expected Illegal argument; got %v", err)
	}
}

func TestAuthorize_BatchCheck_PerItemFailureDoesNotAbort(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: true},
	})
	results, err := svc.BatchCheck(context.Background(), []CheckRequest{
		{Subject: "user:usr_alice", Resource: ResourceRef{Type: "x", ID: "1"}, Action: "x.x.list", RequiredRelation: "viewer"},
		{Subject: "", Resource: ResourceRef{Type: "x", ID: "2"}, Action: "x.x.list", RequiredRelation: "viewer"}, // bad
		{Subject: "user:usr_carol", Resource: ResourceRef{Type: "x", ID: "3"}, Action: "x.x.list", RequiredRelation: "viewer"},
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results; got %d", len(results))
	}
	if !results[0].Allowed {
		t.Errorf("expected idx0 allowed")
	}
	if results[1].Allowed {
		t.Errorf("expected idx1 denied (bad subject)")
	}
	if !results[2].Allowed {
		t.Errorf("expected idx2 allowed")
	}
}

// TestAuthorize_BatchCheck_UnavailableFailsWholeBatchNoLeak — «спросить не
// удалось» НЕ схлопывается в пообъектный отказ.
//
// Схлопывание стоило бы двух разных вещей сразу: (а) текст отказа хранилища
// уезжает на поверхность, которую видит арендатор, (б) временная недоступность
// подаётся как ПОСТОЯННЫЙ отказ, то есть 403 вместо повторяемого 503. Пачка
// обязана вести себя как одиночная проверка — упасть целиком с сигнальной
// ошибкой iamerr.ErrUnavailable.
//
// ФИКСТУРА ПЕРЕПИСАНА ПОД НЫНЕШНЮЮ ОТВЕЧАЮЩУЮ СТОРОНУ. Здесь стоял ответ
// HTTP-транспорта внешнего движка прав — адрес и идентификатор чужого хранилища.
// Такого текста не бывает: отвечает своя база, и утечка, которой этот файл
// стережёт, выглядит теперь как строка подключения pgx — узел, порт, учётка, имя
// базы (`security.md` §Hardening-инвариант 1 называет ровно её). Правдоподобная
// фикстура прячет дефект, который сама же и кормит, поэтому подставляется та
// форма, которую производит настоящий отказ.
func TestAuthorize_BatchCheck_UnavailableFailsWholeBatchNoLeak(t *testing.T) {
	const storeTransportLeak = "failed to connect to host=kaname-pg.kacho.svc user=kaname " +
		"database=kaname: dial error (dial tcp 10.0.0.5:5432: connect: connection refused)"
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkErr: errors.New(storeTransportLeak)},
	})
	results, err := svc.BatchCheck(context.Background(), []CheckRequest{
		{Subject: "user:usr_alice", Resource: ResourceRef{Type: "x", ID: "1"}, Action: "x.x.list", RequiredRelation: "viewer"},
	})
	if err == nil {
		t.Fatalf("ждали отказа ВСЕЙ пачки на недоступном хранилище; got results=%v err=nil", results)
	}
	if !errors.Is(err, iamerr.ErrUnavailable) {
		t.Errorf("expected ErrUnavailable sentinel (retryable, fail-closed); got %v", err)
	}
	if results != nil {
		t.Errorf("expected nil results on whole-batch failure; got %v", results)
	}
	for _, r := range results {
		for _, dr := range r.DenyReasons {
			if strings.Contains(dr, "kaname-pg") || strings.Contains(dr, "10.0.0.5") {
				t.Errorf("УТЕЧКА: текст отказа несёт координаты хранилища: %q", dr)
			}
		}
	}
}

func TestAuthorize_BatchCheck_TooLarge(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: true},
	})
	checks := make([]CheckRequest, 101)
	_, err := svc.BatchCheck(context.Background(), checks)
	if err == nil || !strings.Contains(err.Error(), "batch size") {
		t.Errorf("expected batch-too-large error; got %v", err)
	}
}

func TestAuthorize_RelationStoreUnavailable_ReturnsUnavailable(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkErr: errors.New("connection refused")},
	})
	_, err := svc.Check(context.Background(), CheckRequest{
		Subject:          "user:x",
		Resource:         ResourceRef{Type: "x", ID: "y"},
		Action:           "x.x.list",
		RequiredRelation: "viewer",
	})
	if err == nil || !strings.Contains(err.Error(), "authz unavailable") {
		t.Errorf("expected authz unavailable; got %v", err)
	}
}

// TestAuthorize_Check_UnknownVerb_DeniesEvenForViewerSubject — M2: a subject
// который хранилище отношений разрешило бы (checkResp:true), всё равно должен получать отказ
// для глагола, не объявленного типом объекта в каталоге модуля. Закрыто при отказе:
// нераспознанное (возможно изменяющее) действие никогда молча не понижается до
// отношение чтения. Близнец — TestAuthorize_Check_KnownMutatingVerb_StillMaps: тот
// же каталог, объявленный глагол.
func TestAuthorize_Check_UnknownVerb_DeniesEvenForViewerSubject(t *testing.T) {
	mock := &mockRelations{checkResp: true} // the relation store would ALLOW
	svc := NewAuthorizeService(AuthorizeServiceConfig{Relations: mock, Catalog: catalog.Fixed{F: moduleVerbFacts(t)}})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:  "user:usr_readonly",
		Resource: ResourceRef{Type: "registry_repository", ID: "reg00000000000000001/app"},
		Action:   "registry.repositories.frobnicate", // verb the type does not declare
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected DENIED for unknown verb (over-permissive viewer mapping); got allowed")
	}
	if mock.checkCalls != 0 {
		t.Errorf("unknown verb must short-circuit BEFORE the per-object question; got %d calls", mock.checkCalls)
	}
	if len(res.DenyReasons) == 0 {
		t.Fatalf("expected a deny_reason explaining the unresolved action")
	}
}

// TestAuthorize_Check_KnownMutatingVerb_StillMaps — защита: изменяющий глагол,
// объявленный типом объекта в каталоге модуля, разрешается в своё отношение
// (delete → v_delete) и доходит до пообъектного вопроса.
func TestAuthorize_Check_KnownMutatingVerb_StillMaps(t *testing.T) {
	mock := &mockRelations{checkResp: true}
	svc := NewAuthorizeService(AuthorizeServiceConfig{Relations: mock, Catalog: catalog.Fixed{F: moduleVerbFacts(t)}})
	res, err := svc.Check(context.Background(), CheckRequest{
		Subject:  "user:usr_admin",
		Resource: ResourceRef{Type: "registry_repository", ID: "reg00000000000000001/app"},
		Action:   "registry.repositories.delete", // declared mutating verb -> v_delete
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !res.Allowed {
		t.Fatalf("known mutating verb must still resolve and allow; deny=%v", res.DenyReasons)
	}
	if mock.checkCalls != 1 {
		t.Errorf("known verb must reach the per-object question exactly once; got %d", mock.checkCalls)
	}
	if mock.lastRelation != "v_delete" {
		t.Errorf("declared verb must ask its verb relation v_delete; got %q", mock.lastRelation)
	}
}

// ── CheckRelation — relation-native gate ─────────────────────────────────

func TestAuthorize_CheckRelation_AllowsWhenTheRelationStoreAllows(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: true},
	})
	res, err := svc.CheckRelation(context.Background(), CheckRelationRequest{
		Subject:  "user:usr_alice",
		Relation: "viewer",
		Object:   "vpc_network:enp_x",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !res.Allowed {
		t.Fatalf("expected allowed; deny=%v", res.DenyReasons)
	}
}

func TestAuthorize_CheckRelation_DeniesNoPath(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: false /* no directResp -> rich-deny falls back */},
	})
	res, err := svc.CheckRelation(context.Background(), CheckRelationRequest{
		Subject:  "user:usr_bob",
		Relation: "editor",
		Object:   "vpc_network:enp_y",
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected deny")
	}
	if len(res.DenyReasons) != 1 {
		t.Fatalf("expected single deny_reason; got %v", res.DenyReasons)
	}
	got := res.DenyReasons[0]
	// Rich-deny format: subject + relation + object + fallback tail.
	for _, want := range []string{
		"user:usr_bob",
		`lacks relation "editor"`,
		"vpc_network:enp_y",
		"no direct relations granted",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("deny_reason missing %q; got %q", want, got)
		}
	}
}

func TestAuthorize_CheckRelation_RejectsMissingFields(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkResp: true},
	})
	cases := []CheckRelationRequest{
		{Relation: "viewer", Object: "vpc_network:e"},
		{Subject: "user:u", Object: "vpc_network:e"},
		{Subject: "user:u", Relation: "viewer"},
	}
	for i, req := range cases {
		_, err := svc.CheckRelation(context.Background(), req)
		if err == nil || !strings.HasPrefix(err.Error(), "Illegal argument") {
			t.Errorf("case %d: expected Illegal argument err; got %v", i, err)
		}
	}
}

func TestAuthorize_CheckRelation_UnavailableWhenNoRelationStore(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{})
	_, err := svc.CheckRelation(context.Background(), CheckRelationRequest{
		Subject: "user:u", Relation: "viewer", Object: "vpc_network:e",
	})
	// Backend-unavailable is now carried by the typed iamerr.ErrUnavailable
	// sentinel (handlers classify via errors.Is, not an error-text prefix); the
	// client-facing text still reads "authz unavailable".
	if err == nil || !errors.Is(err, iamerr.ErrUnavailable) {
		t.Errorf("expected ErrUnavailable-wrapped err; got %v", err)
	}
	if !strings.Contains(err.Error(), "authz unavailable") {
		t.Errorf("expected message to mention authz unavailable; got %v", err)
	}
}

func TestAuthorize_CheckRelation_StoreErrorIsUnavailable(t *testing.T) {
	svc := NewAuthorizeService(AuthorizeServiceConfig{
		Relations: &mockRelations{checkErr: errors.New("openfga check: status 503")},
	})
	_, err := svc.CheckRelation(context.Background(), CheckRelationRequest{
		Subject: "user:u", Relation: "viewer", Object: "vpc_network:e",
	})
	if err == nil || !errors.Is(err, iamerr.ErrUnavailable) {
		t.Errorf("expected ErrUnavailable-wrapped err; got %v", err)
	}
	if !strings.Contains(err.Error(), "authz unavailable") {
		t.Errorf("expected message to mention authz unavailable; got %v", err)
	}
}

// BatchCheckWithContext — ПАКЕТНАЯ ДВЕРЬ К ТОМУ ЖЕ ОРАКУЛУ, из которого отвечает
// пообъектная. Своего ответа у неё нет намеренно: дублёр, отвечающий партии не
// то, что отвечает по одному, скрыл бы ровно то расхождение, ради которого он и
// подставляется.
func (m *mockRelations) BatchCheckWithContext(ctx context.Context, subject, relation string,
	objects []string, condCtx map[string]any) ([]bool, error) {
	out := make([]bool, len(objects))
	for i, object := range objects {
		allowed, err := m.CheckWithContext(ctx, subject, relation, object, condCtx)
		if err != nil {
			return nil, err
		}
		out[i] = allowed
	}
	return out, nil
}

// DirectRelationsMany — та же диагностика о странице, тем же оракулом.
func (m *mockRelations) DirectRelationsMany(ctx context.Context, subject, objectType string,
	objectIDs []string, limit int) (map[string][]string, error) {
	out := make(map[string][]string, len(objectIDs))
	for _, objectID := range objectIDs {
		rels, err := m.DirectRelations(ctx, subject, objectType, objectID, limit)
		if err != nil {
			return nil, err
		}
		if len(rels) > 0 {
			out[objectID] = rels
		}
	}
	return out, nil
}
