// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// CompleteModuleSeedRoleProjection completes the ordinary selector and verb
// axes in the role installation transaction, after the owner module, exact
// role root and rule references have been held or written by the producer.
// The signed seed later verifies the independent owner-approved witness.
func (w *roleWriter) CompleteModuleSeedRoleProjection(ctx context.Context, authored domain.Role, bundle *granteffect.Bundle) error {
	if bundle.Validate() != nil || authored.ID != domain.SystemRoleID(authored.Name) {
		return kaname.ErrSemanticIdentityUnavailable
	}
	identity := bundle.Identity()
	const heldIdentity = `SELECT EXISTS (SELECT FROM kaname.authority_protocol_read_bundle() b
 WHERE (b.model_id,b.catalog_id,b.projector_version)=($1::text,$2::text,$3::text))
 AND EXISTS (SELECT FROM ONLY kaname.roles r WHERE r.id=$4 AND r.live)`
	if err := requireCredentialWriterProof(ctx, w.tx, heldIdentity,
		identity.ModelID, identity.CatalogID, identity.ProjectorVersion, authored.ID); err != nil {
		return err
	}
	role, err := w.Get(ctx, authored.ID)
	if err != nil {
		return err
	}
	if role.Name != authored.Name || role.OwnerModule != authored.OwnerModule || !role.IsSystem ||
		role.ClusterID != domain.ClusterSingletonID {
		return kaname.ErrSemanticIdentityUnavailable
	}
	projection, err := bundle.Projection(role)
	if err != nil {
		return err
	}
	if len(projection.Capabilities) != 0 {
		return fmt.Errorf("module seed role %s requires an installed capability projection: %w", role.Name, kaname.ErrSemanticIdentityUnavailable)
	}
	if err := w.ReplaceRuleSelectors(ctx, role.ID, projection.Selectors); err != nil {
		return err
	}
	return w.ReplaceRoleVerbs(ctx, role.ID, projection.Verbs)
}
