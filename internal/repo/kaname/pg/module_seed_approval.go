// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ModuleSeedSelection identifies the source of a selected seed document.
type ModuleSeedSelection string

const (
	ModuleSeedImageOwn  ModuleSeedSelection = "image-own"
	ModuleSeedDelivered ModuleSeedSelection = "delivered"
)

// ModuleSeedApprovalTarget pins the writer contract and authority handoff.
// The publication pair is zero/empty for a static authority bundle.
type ModuleSeedApprovalTarget struct {
	grantcoverage.Identity
	WriterContract      int
	PublicationRevision int64
	PublicationDigest   string
}

var ErrModuleSeedApprovalConflict = errors.New("different module seed plan already approved for this document and authority identity")

// StageModuleSeedApproval stores the compiled declaration and returns the approval
// UUID after commit. Pass the selected document directly from its loader.
// The execution path still needs a held proof of the actual role projection,
// scope and subject coordinates before it can use this approval.
func (r *Repository) StageModuleSeedApproval(ctx context.Context, doc manifest.DeliveredDocument,
	selection ModuleSeedSelection, target ModuleSeedApprovalTarget,
) (string, error) {
	if target.ProjectorVersion != granteffect.ProjectorVersion {
		return "", kaname.ErrSemanticIdentityUnavailable
	}
	plan, err := moduleseed.CompileSignedPlan(ctx, doc)
	if err != nil {
		return "", err
	}
	if plan == nil {
		return "", errors.New("module seed approval requires a declared seed")
	}

	var projectedCatalog []byte
	switch selection {
	case ModuleSeedImageOwn:
		if plan.Module() != "iam" || !bytes.Equal(doc.Bytes, servicemanifest.Raw()) {
			return "", errors.New("image-own module seed approval requires the embedded IAM document")
		}
	case ModuleSeedDelivered:
		declared, err := modulecatalog.RowsOf(doc.Manifest)
		if err != nil {
			return "", err
		}
		projectedCatalog, err = catalog.CanonicalJSON(catalog.Halves{Live: catalog.Rows{
			Modules: []string{declared.Module}, Resources: declared.Resources, Verbs: declared.Verbs,
		}})
		if err != nil {
			return "", err
		}
	default:
		return "", errors.New("invalid module seed selection")
	}

	var revision *int64
	if declared, present := doc.Manifest.Revision(); present {
		revision = &declared
	}
	actions := plan.ActionsJSON()
	if selection == ModuleSeedImageOwn && (target.WriterContract == 1 || target.WriterContract == 2) &&
		target.PublicationRevision == 0 && target.PublicationDigest == "" && bytes.Equal(actions, []byte("[]")) {
		approvalID, err := r.replayEmptyImageSeedApproval(ctx, plan, revision, target)
		if err != nil {
			return "", fmt.Errorf("verify seed approval for %s: %w", plan.Module(), err)
		}
		if approvalID != "" {
			return approvalID, nil
		}
	}

	var approvalID string
	err = r.authorityLifecycle(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if selection == ModuleSeedDelivered {
			live, err := (catalogWriter{tx: tx}).ReadModule(ctx, plan.Module())
			if err != nil {
				return err
			}
			actual, err := catalog.CanonicalJSON(catalog.Halves{Live: live})
			if err != nil {
				return err
			}
			if !bytes.Equal(actual, projectedCatalog) {
				return kaname.ErrSemanticIdentityUnavailable
			}
		}
		roleDeclarations, err := moduleSeedRoleDeclarations(ctx, tx, doc.Manifest, selection)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
SELECT kaname.authority_module_seed_approval_stage_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)::text`,
			plan.Module(), string(selection), revision, plan.DocumentDigest(), plan.RawDigest(), plan.EffectDigest(),
			actions, target.WriterContract, target.ModelID, target.CatalogID, target.ProjectorVersion,
			target.PublicationRevision, target.PublicationDigest, roleDeclarations,
		).Scan(&approvalID)
	})
	if err != nil {
		var pgerr *pgconn.PgError
		if errors.As(err, &pgerr) {
			switch pgerr.Code {
			case "P1043":
				err = errors.Join(ErrModuleSeedApprovalConflict, err)
			case "P1036":
				err = errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
			}
		}
		return "", fmt.Errorf("stage seed approval for %s: %w", plan.Module(), err)
	}
	return approvalID, nil
}
