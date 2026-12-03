// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestPeopleFreshnessChecksTheRecoveredTriggerBody(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "migrations", migrations.RegistryDeliveryFile))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	at, body, ok := installedPeopleFreshness(src, sqlTokens(src))
	if !ok || !strings.HasPrefix(src[at:], "EXECUTE format(") {
		t.Fatal("could not recover the guarded trigger body at its installation")
	}
	changed := strings.Replace(body, " RETURN NULL;", " NEW.email := NEW.email;\n RETURN NULL;", 1)
	if body == changed {
		t.Fatal("could not locate the original trigger return")
	}
	for _, tc := range []struct {
		name, body string
		wantWrites int
	}{
		{"recovered body", body, 0},
		{"body with address assignment", changed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeopleText(peopleMigrationSubject)
			judgeNestedPeopleText(sqlTok{at: at, readings: []string{tc.body}}, 1, p, peopleRoutine{})
			if p.routines != 1 || len(p.declared) != 1 || p.returns != 1 || len(p.assigns) != tc.wantWrites {
				t.Fatalf("recovered SQL must use the trigger body judge: routines=%d declared=%v returns=%d writes=%d",
					p.routines, p.declared, p.returns, len(p.assigns))
			}
			if tc.wantWrites != 0 && (p.assigns[0].column != PeopleAddressColumn || p.assigns[0].at != at) {
				t.Fatalf("address assignment lacks its column or installation coordinate: %+v", p.assigns[0])
			}
		})
	}

	installer := peopleFreshnessInstall.FindString(src)
	if installer == "" {
		t.Fatal("could not locate guard and installation statement")
	}
	wrongDigest := strings.Replace(installer, "TG_TABLE_NAME<>'users'", "TG_TABLE_NAME<>'accounts'", 1)
	for name, replacement := range map[string]string{
		"edit without matching digest": wrongDigest,
		"installer in a comment":       "/*" + installer + "*/",
	} {
		t.Run(name, func(t *testing.T) {
			if replacement == installer {
				t.Fatal("fixture must change the installer")
			}
			modified := strings.Replace(src, installer, replacement, 1)
			if _, _, ok := installedPeopleFreshness(modified, sqlTokens(modified)); ok {
				t.Fatal("resolved a trigger body the source does not prove")
			}
		})
	}
}
