// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package modelcompose

import (
	"bytes"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelrender"
)

// RequireCurrentRegistry judges new input even when boot restores the model
// from the journal instead of composing the mounted documents. Archived parts
// still use Compose, which recognizes the two pinned historical blocks.
func RequireCurrentRegistry(m *manifest.Manifest) error {
	var canon []modelrender.Block
	for _, r := range m.Resources {
		if r.ObjectType != "registry_registry" && r.ObjectType != "registry_repository" {
			continue
		}
		if canon == nil {
			canon = modelrender.SplitCanon([]byte(authzmodel.DSL))
		}
		got, err := modelrender.RenderForCanon(r)
		if err != nil {
			return fmt.Errorf("registry: %s: %w", r.ObjectType, err)
		}
		var want []byte
		for _, block := range canon {
			if block.Type == r.ObjectType {
				want = block.Body
				break
			}
		}
		if len(want) == 0 || !bytes.Equal(got, want) {
			return fmt.Errorf("registry: %s requires the current canonical block", r.ObjectType)
		}
	}
	return nil
}
