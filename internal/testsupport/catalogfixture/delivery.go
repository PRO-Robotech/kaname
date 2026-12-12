// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalogfixture

import (
	"context"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

// ApplyDelivery checks that the catalog used by a fixture was actually delivered.
func ApplyDelivery(ctx context.Context, applier *modulecatalog.Applier, delivery ...*manifest.Manifest) error {
	census, err := applier.ApplyAll(ctx, delivery)
	if err != nil {
		return err
	}
	return CheckDelivery(census)
}

// CheckDelivery treats every non-applied module as a fixture failure (kaname#1023).
func CheckDelivery(census modulecatalog.Census) error {
	if len(census.NotApplied) == 0 {
		return nil
	}
	skipped := make([]string, 0, len(census.NotApplied))
	for _, s := range census.NotApplied {
		reason := s.Outcome.String()
		switch s.Outcome {
		case modulecatalog.RevisionStale:
			reason = "младшая редакция"
		case modulecatalog.RevisionConflict:
			reason = "конфликт содержимого"
		}
		skipped = append(skipped, fmt.Sprintf("модуль %q — %s (объявлена %s, применена %s)",
			s.Module, reason, editionText(s.Declared), editionText(s.Previous)))
	}
	return fmt.Errorf("доставка не применена. %s", strings.Join(skipped, ". "))
}

func editionText(edition *modulecatalog.Edition) string {
	if edition == nil {
		return "нет"
	}
	return fmt.Sprintf("%d %s", edition.Revision, edition.Digest)
}
