// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

func withModuleSeedRoleProjection(tx moduleroles.TxRunner, bundle *granteffect.Bundle,
	own *manifest.Manifest, applied []*manifest.Manifest,
) moduleroles.TxRunner {
	return moduleroles.WithModuleSeedRoleProjection(tx, bundle, own, applied)
}
