// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IsAnonymousSelfCheck допускает только форму Check без учётных данных и субъекта
// (kaname#959). Публичный unary-допуск дополнительно проверяет личность по перечню.
func IsAnonymousSelfCheck(ctx context.Context, req *iamv1.AuthorizeCheckRequest, modules moduleidentity.Roster) bool {
	if !AnonymousSelfCheckCandidate(ctx, req) {
		return false
	}
	// Проверенный модуль — другой вызывающий. Сертификат собственного REST-входа
	// обозначает транспортный переход.
	_, module := modules.FromContext(ctx)
	return !module
}

// AnonymousSelfCheckCandidate проверяет форму и отсутствие предъявленных
// учётных данных. Допуск также требует проверки личности модуля.
func AnonymousSelfCheckCandidate(ctx context.Context, req *iamv1.AuthorizeCheckRequest) bool {
	if req == nil || req.GetSubject() != "" || req.GetContext() != nil ||
		req.GetRequiredRelation() != "" || req.GetResource() == nil || req.GetAction() == "" {
		return false
	}
	// Наличие, а не principal по умолчанию или распознанная схема учётных данных:
	// даже пустой/неподдерживаемый Authorization не должен становиться анонимным.
	if _, present := operations.PrincipalFromContextOK(ctx); present {
		return false
	}
	if _, present := callerorigin.From(ctx); present {
		return false
	}
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if _, present := md[presentedcred.MetadataKey]; present {
			return false
		}
	}
	return true
}
