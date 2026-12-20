// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

// Полный каталог должен соответствовать опубликованным решениям без исключений.
func TestReviewRecordWithPerformedEventAssertsItsSanction(t *testing.T) {
	t.Parallel()
	root, prefix := platformtree.RequireCorpus(t)
	ownDir := root
	if prefix != "" {
		ownDir = root + "/" + prefix
	}

	findings, census, err := check.AuditReviewRecordSanction(ownDir, check.ReviewRecordsDir)
	if err != nil {
		t.Fatalf("проверка НЕ ИСПОЛНЯЛАСЬ: %v", err)
	}
	if census.Judged == 0 {
		t.Fatalf("ни одной записи с санкционирующим вердиктом и исполненным событием: ветвь "+
			"суждения не исполнялась, и молчание гейта ничего не означает (%s)", census)
	}

	for _, finding := range findings {
		t.Error(finding)
	}
	t.Logf("Перепись ревью — %s", census)
}
