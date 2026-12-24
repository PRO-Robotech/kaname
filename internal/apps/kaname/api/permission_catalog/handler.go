// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package permission_catalog

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Handler — gRPC server for PermissionCatalogService.
type Handler struct {
	iamv1.UnimplementedPermissionCatalogServiceServer

	list        *ListPermissionCatalogUseCase
	sessions    authzguard.OperationSessions
	publicLogin bool
}

// NewHandler projects the catalog for a caller established by its invoker.
// A caller with session references still needs a confirmed login.
func NewHandler(list *ListPermissionCatalogUseCase) *Handler {
	return &Handler{list: list}
}

// NewPublicHandler requires a verified caller and confirms session-backed
// logins on the primary. The public listener enforces cluster.viewer.
func NewPublicHandler(list *ListPermissionCatalogUseCase, sessions authzguard.OperationSessions) *Handler {
	return &Handler{list: list, sessions: sessions, publicLogin: true}
}

// ListPermissionCatalog returns the grantable taxonomy for the pinned publication.
// The same platform catalog serves each valid login scope.
func (h *Handler) ListPermissionCatalog(ctx context.Context, _ *iamv1.ListPermissionCatalogRequest) (*iamv1.ListPermissionCatalogResponse, error) {
	_, hasSession := callerorigin.SessionIDFrom(ctx)
	_, hasIssuance := callerorigin.CredentialIDFrom(ctx)
	if h.publicLogin || hasSession || hasIssuance {
		if _, verified := authzguard.VerifiedPublicPrincipal(ctx); !verified {
			return nil, authzguard.PermissionDenied()
		}
		_, valid, err := authzguard.ResolveReadLogin(ctx, h.sessions)
		if err != nil {
			return nil, shared.MapRepoErr(err)
		}
		if !valid {
			return nil, authzguard.PermissionDenied()
		}
	}
	cat, err := h.list.Execute(ctx)
	if err != nil {
		return nil, err
	}
	return catalogToProto(cat), nil
}

// catalogToProto projects the use-case Catalog DTO onto the proto wire shape
// (camelCase on the wire via the proto field json tags).
func catalogToProto(c Catalog) *iamv1.ListPermissionCatalogResponse {
	modules := make([]*iamv1.CatalogModule, 0, len(c.Modules))
	for _, m := range c.Modules {
		resources := make([]*iamv1.CatalogResource, 0, len(m.Resources))
		for _, r := range m.Resources {
			resources = append(resources, &iamv1.CatalogResource{
				Resource:         r.Resource,
				HasVerbRelations: r.HasVerbRelations,
				HasListEndpoint:  r.HasListEndpoint,
				LabelSelectable:  r.LabelSelectable,
				Verbs:            r.Verbs,
			})
		}
		modules = append(modules, &iamv1.CatalogModule{
			Module:    m.Module,
			Resources: resources,
		})
	}
	// Снятое едет ОТДЕЛЬНЫМ полем верхнего уровня, а не признаком внутри
	// `CatalogResource`: перечень грантуемого остаётся тем же, каким его читает
	// клиент, написанный до появления поля.
	retired := make([]*iamv1.RetiredResource, 0, len(c.Retired))
	for _, r := range c.Retired {
		retired = append(retired, &iamv1.RetiredResource{
			Resource:     r.Resource,
			SupersededBy: r.SupersededBy,
		})
	}
	return &iamv1.ListPermissionCatalogResponse{
		Modules:          modules,
		RetiredResources: retired,
		ClosedVerbs:      c.ClosedVerbs,
		WildcardPolicy: &iamv1.WildcardPolicy{
			VerbWildcardAllowedCustom:        c.Wildcard.VerbWildcardAllowedCustom,
			ModuleResourceWildcardSystemOnly: c.Wildcard.ModuleResourceWildcardSystemOnly,
		},
	}
}
