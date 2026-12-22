// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

type migrationDelivery struct {
	contract  manifest.Contract
	documents []manifest.DeliveredDocument
	manifests []*manifest.Manifest
}

func loadMigrationDelivery(dir string) (migrationDelivery, error) {
	if dir == "" {
		return migrationDelivery{}, nil
	}
	// The operator passes the directory with --manifest-dir. Load the contract
	// with the standard file and environment precedence, without service validation.
	cfg, err := config.Load(os.Getenv("KANAME_CONFIG_PATH"))
	if err != nil {
		return migrationDelivery{}, fmt.Errorf("load config for manifests.contract: %w", err)
	}
	documents, report, err := modulecatalog.LoadDelivery(dir, cfg.Manifests.Contract)
	if err != nil {
		return migrationDelivery{}, err
	}
	return migrationDelivery{contract: cfg.Manifests.Contract, documents: documents, manifests: report.Manifests}, nil
}
