// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// caller_authority.go проверяет право вызывающего запрашивать решения
// в методах Check, BatchCheck, ListSubjects и ExpandRelations.
//
// It is NOT an inner second opinion behind a narrower outer one. The proto
// comment on these RPCs says the gateway admits only callers holding
// `iam.subjects.checkAuthorization` on the subject/resource; there is no such
// permission in the catalog and no such relation in the model. What the catalog
// actually asks for all four public RPCs is `viewer` on the cluster singleton —
// and the cluster bootstrap deliberately grants that relation to the class `authenticated`, so
// the global reference catalog (regions, zones, disk types) is readable by
// anyone authenticated. Every authenticated subject therefore answers the
// gateway's question, and this file is the ONLY thing deciding who may ask the
// service "may subject X do Y to object Z" or enumerate the subjects that can
// reach an object.
//
// Пользователь и сервисный аккаунт подтверждают полномочия в обработчике.
// Внутренний слушатель :9091 допускает модули kacho-vpc, kacho-compute
// и kacho-nlb по проверенному сертификату mTLS (cmd/kaname/grpc_register.go).

package authorize

import (
	"context"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// callerAuthorityRelations — FGA relations on the queried resource that grant a
// tenant caller the authority to ask authz questions about OTHER subjects on
// that resource (delegated administration). `admin` is the canonical resource
// authority and, today, the only one the model defines for this purpose.
//
// It used to also carry `checkAuthorization`, "mirroring the gateway's documented
// relation". No such relation exists in the canonical model, so that arm could
// only ever Check-error and be skipped: a branch documenting a contract the
// system never produces, paid for with a second FGA round-trip on every denial.
// If delegated "may ask about others" is wanted as its own grantable authority
// (rather than riding on `admin`), it has to be declared in
// proto/kaname/cloud/iam/v1/fga_model.fga first — then added here.
var callerAuthorityRelations = []string{"admin"}

// authorizeCaller проверяет право запрашивать решения. Допущенный модуль
// может вызывать RPC без субъекта арендатора. Остальные вызывающие могут
// запросить решение о себе, с правом администратора кластера или с правом
// на ресурс. Для ListSubjects и ExpandRelations нужно одно из двух прав.
//
// Fail-closed on every degraded mode (nil checker, Check transport error): a
// tenant principal that cannot prove authority is denied, never allowed.
//
// ОТКАЗЫ РАЗНЫЕ, И РАЗЛИЧИЕ НАЗЫВАЕТСЯ КОДОМ (kacho#665). Отказ в правах говорит
// вызывающему «повтор бессмыслен»: решение зависит от тройки (субъект,
// отношение, объект), и одинаковый повтор не меняет ни одного из трёх. Если же
// хотя бы один заданный вопрос остался БЕЗ ОТВЕТА (хранилище отношений не
// отвечает), о правах не сказано ничего, и ответом идёт `Unavailable` — тот же
// код, которым этот же обработчик отвечает на недоступность движка вердиктов
// ниже по телу. Fail-closed не ослабляется: вызов отвергнут в обоих случаях.
func (h *Handler) authorizeCaller(ctx context.Context, callerSubject string, modulePeer bool, subject string, res *iamv1.ResourceRef) error {
	if callerSubject == "" {
		return h.authorizeAnonymousPeer(modulePeer)
	}
	return authorizeNamed(ctx, h.authority, callerSubject, subject, res)
}

func authorizeNamed(ctx context.Context, checker authzguard.RelationChecker, callerSubject, subject string, res *iamv1.ResourceRef) error {
	// A caller can ask about itself. Only the decision reader can grant the requested action.
	if subject != "" && callerSubject == subject {
		return nil
	}
	// unanswered — неполадка на ЛЮБОМ из заданных ниже вопросов. Копится, а не
	// возвращается сразу: разрешению второе мнение не нужно, поэтому «да» любого
	// последующего вопроса сильнее неполадки на предыдущем.
	var unanswered error

	// Cluster-admin flat super-gate. Ответ берётся ВМЕСТЕ с причиной
	// (`…PlainE`), а не булевым сокращением: у запроса с подстановочным
	// идентификатором объекта полоса «право на этот объект» не исполняется вовсе,
	// и тогда неполадка сверх-гейта — единственный вопрос, оставшийся без
	// ответа. Проглотив её, обработчик отвечал бы терминальным отказом на
	// мигание хранилища.
	admin, adminErr := authzguard.SubjectIsClusterAdminPlainE(ctx, checker, callerSubject)
	if admin {
		return nil
	}
	if adminErr != nil {
		unanswered = adminErr
	}
	// Delegated authority on the specific queried resource.
	if checker != nil && res != nil {
		rType, rID := strings.ToLower(res.GetType()), res.GetId()
		if rType != "" && rID != "" && rID != "*" {
			object := rType + ":" + rID
			for _, rel := range callerAuthorityRelations {
				allowed, err := checker.Check(ctx, callerSubject, rel, object)
				switch {
				case err != nil:
					unanswered = err
				case allowed:
					return nil
				}
			}
		}
	}
	// Отказ — решение ТОЛЬКО когда каждый заданный вопрос получил ответ.
	// Сырая ошибка наружу не идёт (§Hardening #1): текст хранилища
	// отношений может нести адрес и диагностику движка.
	if unanswered != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	return status.Error(codes.PermissionDenied, "permission denied")
}

// authorizeAnonymousPeer decides the fate of an anonymous / system principal
// (PrincipalSubject !ok) reaching the inner gate. The only legitimate
// no-tenant-principal caller of AuthorizeService is a cluster-internal module
// PDP peer, which is identified by a VERIFIED mTLS module SAN
// (spiffe://<trust-domain>/ns/<ns>/sa/kacho-<svc>) on the :9091 internal listener —
// NOT by the mere absence of a principal. It returns nil (allow) only when:
//
//   - a verified module SAN is present (genuine internal PDP peer — the internal
//     listener's CallerPolicy verified-cert floor is the governing outer gate); OR
//   - the deployment explicitly opted into the insecure-listener posture
//     (WithInsecureAnonymousPeer), where there is no mTLS at all so the
//     public/internal listeners are indistinguishable — mirroring
//     authzguard.CallerPolicy / RelationWriteGate.
//
// Otherwise the caller reached the PUBLIC :9090 listener with no credentials and
// is DENIED — fail-closed, closing the public-listener authorization-oracle
// bypass. Denial is the DEFAULT: an omitted setter lands here, because that is
// what a wiring mistake must produce.
func (h *Handler) authorizeAnonymousPeer(modulePeer bool) error {
	if modulePeer || h.insecureAnonymousPeer {
		return nil
	}
	return status.Error(codes.PermissionDenied, "permission denied")
}

// readCallerModule проверяет модуль по тому же перечню, что и слушатель.
// An empty result means no recognized module. Bind any page continuation
// to the same module identity that passed this admission.
func (h *Handler) readCallerModule(ctx context.Context) string {
	peer, recognized := h.modules.FromContext(ctx)
	if !recognized {
		return ""
	}
	return peer.Namespace + "/" + peer.Account
}

// withCheckGate moves the named caller's authority onto the same snapshot
// as the decision. Each RPC is responsible for admitting a module peer.
func withCheckGate(ctx context.Context, caller string, questions []*iamv1.AuthorizeCheckRequest, anchor string) (context.Context, func() bool) {
	// No result may be disclosed if a decorator drops the callback, changes
	// the question order or omits part of a mixed batch.
	remaining := questions
	gate := func(ctx context.Context, checker authzguard.RelationChecker, question service.CheckRequest, within bool) error {
		if len(remaining) == 0 || checker == nil {
			return iamerr.ErrUnavailable
		}
		original := remaining[0]
		q := reqToService(original)
		if question.Subject != q.Subject || question.Resource != q.Resource || question.Action != q.Action || question.RequiredRelation != q.RequiredRelation {
			return iamerr.ErrUnavailable
		}
		if !within && question.Subject != caller {
			return iamerr.ErrPermissionDenied
		}
		if err := authorizeNamed(ctx, checker, caller, question.Subject, original.GetResource()); err != nil {
			if status.Code(err) == codes.PermissionDenied {
				return iamerr.ErrPermissionDenied
			}
			return iamerr.ErrUnavailable
		}
		remaining = remaining[1:]
		return nil
	}
	return service.WithCheckCallerAuthority(ctx, domain.ProjectID(anchor), gate), func() bool { return len(remaining) == 0 }
}

func withEnumerationGate(ctx context.Context, caller string, resource *iamv1.ResourceRef) (context.Context, func() bool) {
	target := service.ResourceRef{Type: resource.GetType(), ID: resource.GetId()}
	complete := false
	gate := func(ctx context.Context, checker authzguard.RelationChecker, question service.ResourceRef) error {
		if complete || checker == nil || question != target {
			return iamerr.ErrUnavailable
		}
		if err := authorizeNamed(ctx, checker, caller, "", resource); err != nil {
			if status.Code(err) == codes.PermissionDenied {
				return iamerr.ErrPermissionDenied
			}
			return iamerr.ErrUnavailable
		}
		complete = true
		return nil
	}
	return service.WithEnumerationCallerAuthority(ctx, gate), func() bool { return complete }
}
