// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/jackc/pgx/v5"
)

const moduleRoleOwnerLoginSQL = `SELECT current_user=session_user AND current_setting('role')='none'
 AND session_user::text=$1 AND EXISTS (
  SELECT FROM pg_catalog.pg_namespace n
  JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relowner=n.nspowner
  JOIN pg_catalog.pg_roles r ON r.oid=n.nspowner
  WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol'
    AND r.rolname=session_user AND r.rolcanlogin)`

// ValidateModuleRolesGen1Owner checks the command connection. Every role
// transaction repeats the same check before giving the applier a writer.
func (r *Repository) ValidateModuleRolesGen1Owner(ctx context.Context) error {
	if r == nil || r.master == nil || r.fullContract != nil {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return r.requireModuleRolesGen1Owner(ctx, r.master)
}

func (r *Repository) requireModuleRolesGen1Owner(ctx context.Context, q credentialWriterQueryer) error {
	if err := requireCredentialWriterProof(ctx, q, moduleRoleOwnerLoginSQL, r.master.Config().ConnConfig.User); err != nil {
		return fmt.Errorf("применение ролей требует прямого подключения LOGIN владельца миграций: %w", err)
	}
	return nil
}

// ApplyModuleRolesGen1 installs the selected manifest's system roles using
// the existing Gen1 installation entry with a direct schema-owner LOGIN.
// The normal startup uses the ordinary installation writer with its own LOGIN.
func (r *Repository) ApplyModuleRolesGen1(ctx context.Context, bundle *granteffect.Bundle, m *manifest.Manifest,
	selection ModuleSeedSelection, rights moduleroles.RightsExport,
) (moduleroles.Report, error) {
	if r == nil || r.master == nil || r.fullContract != nil || bundle.Validate() != nil || m == nil || m.Digest() == "" {
		return moduleroles.Report{}, kaname.ErrSemanticIdentityUnavailable
	}
	actor := r.master.Config().ConnConfig.User
	runner := moduleRoleGen1OwnerTx{repo: r, bundle: bundle}
	switch selection {
	case ModuleSeedImageOwn:
		own, err := servicemanifest.Load()
		if err != nil {
			return moduleroles.Report{}, err
		}
		if m.Module != own.Module || m.Digest() != own.Digest() {
			return moduleroles.Report{}, kaname.ErrSemanticIdentityUnavailable
		}
		applier := moduleroles.NewApplier(moduleroles.WithModuleSeedRoleProjection(runner, bundle, own, nil), rights)
		return applier.ApplyImage(ctx, own, actor)
	case ModuleSeedDelivered:
		if m.Module == "iam" {
			return moduleroles.Report{}, kaname.ErrSemanticIdentityUnavailable
		}
		edition := kaname.AuthorityModuleEdition{Module: m.Module}
		if declared := modulecatalog.DeclaredEdition(m); declared != nil {
			edition.Revision, edition.Digest = declared.Revision, declared.Digest
		}
		runner.edition = &edition
		applier := moduleroles.NewApplier(moduleroles.WithModuleSeedRoleProjection(runner, bundle, nil, []*manifest.Manifest{m}), rights)
		return applier.Apply(ctx, m, actor)
	default:
		return moduleroles.Report{}, kaname.ErrSemanticIdentityUnavailable
	}
}

type moduleRoleGen1OwnerTx struct {
	repo    *Repository
	bundle  *granteffect.Bundle
	edition *kaname.AuthorityModuleEdition
}

func (r moduleRoleGen1OwnerTx) RunInWriteTx(ctx context.Context, fn func(context.Context, moduleroles.RoleWriter) error) error {
	// Installation entry requires a fresh transaction and holds the global
	// authority gate until commit, including during the bundle checks.
	return runInstallationTx(ctx, r.repo.master, kaname.AuthorityRole, func(tx pgx.Tx) error {
		if err := r.repo.requireModuleRolesGen1Owner(ctx, tx); err != nil {
			return err
		}
		id := r.bundle.Identity()
		if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerProfileSQL+` AND kaname.authority_staged_contract_validate_v3()`,
			id.ModelID, id.CatalogID, id.ProjectorVersion, r.bundle.ModelSource(), r.bundle.CanonicalCatalog()); err != nil {
			return err
		}
		if err := authorityCatalogMatches(ctx, tx, r.bundle); err != nil {
			return err
		}
		writer := &roleWriter{roleReader: roleReader{tx: tx}}
		return fn(ctx, moduleRoleGen1OwnerWriter{roleWriter: writer, edition: r.edition})
	})
}

type moduleRoleGen1OwnerWriter struct {
	*roleWriter
	edition *kaname.AuthorityModuleEdition
}

func (w moduleRoleGen1OwnerWriter) LockOwnerModule(ctx context.Context, module string) error {
	if err := w.roleWriter.LockOwnerModule(ctx, module); err != nil {
		return err
	}
	if w.edition == nil {
		return nil
	}
	return authorityEditionsMatch(ctx, w.tx, []kaname.AuthorityModuleEdition{*w.edition})
}
