// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/service"
)

const externalMetadataGet = `
	SELECT r.object_type, statement_timestamp()
	  FROM kaname.catalog_resource r
	  JOIN kaname.catalog_verb v ON (v.module, v.resource) = (r.module, r.resource)
	 WHERE r.dotted = $1 AND r.live AND r.module <> 'iam'
	   AND v.live AND v.per_object AND v.verb = 'get'`

// Only coordinates are read here. Labels are read after the object verdict.
const externalMetadataScope = `
	SELECT scopes.active, scopes.account_id, m.object_id IS NOT NULL,
	       coalesce(m.parent_project_id, '') = '' OR EXISTS (
	           SELECT FROM kaname.projects p WHERE p.id = m.parent_project_id AND p.account_id = m.parent_account_id
	       )
	FROM (` + decisionScopeRows + `) scopes
	LEFT JOIN kaname.resource_mirror m ON m.object_type = $4 AND m.object_id = $5`

// Сверяем только идентичность уже подтверждённой модели. Совпадение головы
// и активной редакции связывает планы запроса с каталогом в снимке чтения.
const externalMetadataPublication = `
	SELECT EXISTS (
		SELECT 1
		FROM (
			SELECT revision, digest, catalog_id
			FROM ONLY kaname.publication_model_revision ORDER BY revision DESC LIMIT 1
		) head
		CROSS JOIN ONLY kaname.authority_semantic_identity identity
		WHERE NOT pg_is_in_recovery()
		  AND head.revision = $1 AND head.digest = $2 AND head.catalog_id = $3
		  AND identity.singleton AND identity.phase = 'active' AND identity.protocol_version = 1
		  AND 'sha256:' || identity.model_id = head.digest AND identity.catalog_id = head.catalog_id
		  AND identity.projector_version = $4
	)`

// ResourceMetadataRepo читает метки внешнего ресурса после штатной проверки
// объектного права get. Для ресурсов IAM действуют их собственные обработчики.
type ResourceMetadataRepo struct {
	primary *pgxpool.Pool
	plans   *authzmodel.Plans
}

func NewResourceMetadataRepo(primary *pgxpool.Pool, plans *authzmodel.Plans) *ResourceMetadataRepo {
	return &ResourceMetadataRepo{primary: primary, plans: plans}
}

func (r *ResourceMetadataRepo) ReadAuthorizedMirrorMetadata(
	ctx context.Context, subject, dottedType, objectID string,
) (domain.ResourceMetadata, error) {
	var out domain.ResourceMetadata
	module, resource, dotted := strings.Cut(dottedType, ".")
	if !dotted || module == "" || resource == "" || strings.Contains(resource, ".") || strings.TrimSpace(objectID) == "" {
		return out, iamerr.Wrapf(iamerr.ErrInvalidArg, "resourceType and resourceId are required; use a module.resource type")
	}
	if r.primary == nil || r.plans == nil {
		return out, iamerr.ErrUnavailable
	}

	// Каталог, основания доступа и зеркало читаются с ведущей БД на одном снимке.
	// Отдельное чтение после решения могло бы вернуть уже перерегистрированный объект.
	tx, err := r.primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, fmt.Errorf("%w: открыть снимок метаданных: %w", iamerr.ErrUnavailable, err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	plans := r.plans
	if snapshot, pinned := authzsnapshot.FromContext(ctx); pinned {
		var confirmed bool
		err := tx.QueryRow(ctx, externalMetadataPublication,
			snapshot.Revision, snapshot.Digest, snapshot.CatalogID, granteffect.ProjectorVersion).Scan(&confirmed)
		if err != nil {
			return out, fmt.Errorf("%w: сверить редакцию метаданных: %w", iamerr.ErrUnavailable, err)
		}
		if !confirmed {
			return out, iamerr.ErrUnavailable
		}
		plans = snapshot.Plans
	}

	var modelType string
	var decisionAt time.Time
	err = tx.QueryRow(ctx, externalMetadataGet, dottedType).Scan(&modelType, &decisionAt)
	if errors.Is(err, pgx.ErrNoRows) || grantcapability.IsInternalObjectType(modelType) {
		return out, iamerr.ErrPermissionDenied
	}
	if err != nil {
		return out, fmt.Errorf("%w: прочитать тип и действие метаданных: %w", iamerr.ErrUnavailable, err)
	}
	// Надзор администратора действует только для координаты, для которой у
	// допущенной модели есть объектный план чтения.
	const relation = "v_get"
	if !plans.Declares(modelType, relation) {
		return out, iamerr.ErrUnavailable
	}
	login, loginOK, err := authzguard.ResolveReadLogin(ctx, primaryDecisionReader{tx: tx})
	if err != nil {
		return out, fmt.Errorf("%w: подтвердить область входа метаданных: %w", iamerr.ErrUnavailable, err)
	}
	if !loginOK || login.Subject != subject {
		return out, iamerr.ErrPermissionDenied
	}
	var active, mirrorFound, coordinatesMatch bool
	var owner domain.AccountID
	err = tx.QueryRow(ctx, externalMetadataScope,
		[]string{modelType}, []string{objectID}, domain.ClusterSingletonID, dottedType, objectID).
		Scan(&active, &owner, &mirrorFound, &coordinatesMatch)
	if err != nil {
		return out, fmt.Errorf("%w: проверить владельца метаданных: %w", iamerr.ErrUnavailable, err)
	}
	// No projection can be released without a consistent owner. For
	// global requests the existing v_get decision only determines
	// whether to report an absent mirror or a coordinate error.
	if !mirrorFound || !coordinatesMatch {
		if login.Account != "" {
			return out, iamerr.ErrPermissionDenied
		}
	} else if !active || !login.Allows(owner) {
		return out, iamerr.ErrPermissionDenied
	}

	verdict := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, plans, decisionAt), personmarks.NewTransaction(tx))
	checker := service.NewAuthorizeService(service.AuthorizeServiceConfig{
		Relations:           verdict,
		ClusterAdminChecker: verdict,
		Now:                 func() time.Time { return decisionAt },
	})
	result, err := checker.CheckRelation(ctx, service.CheckRelationRequest{
		Subject: subject, Relation: relation, Object: modelType + ":" + objectID,
	})
	if err != nil {
		return out, fmt.Errorf("%w: проверить чтение метаданных: %w", iamerr.ErrUnavailable, err)
	}
	if !result.Allowed {
		return out, iamerr.ErrPermissionDenied
	}

	if !mirrorFound {
		return out, iamerr.ErrNotFound
	}
	if !coordinatesMatch {
		return out, iamerr.ErrUnavailable
	}

	row, found, err := resource_mirror.GetByObject(ctx, tx, dottedType, objectID)
	if err != nil {
		return out, fmt.Errorf("%w: прочитать зеркало ресурса: %w", iamerr.ErrUnavailable, err)
	}
	if !found {
		return out, iamerr.ErrNotFound
	}
	return domain.ResourceMetadata{
		ResourceType: row.ObjectType, ResourceID: row.ObjectID,
		Labels: row.Labels, AccessLabels: row.AccessLabels,
	}, nil
}
