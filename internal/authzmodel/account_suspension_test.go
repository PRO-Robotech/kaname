// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmodel

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzplan"
)

// A tenant grant, wildcard or second source would alter this decision.
func TestAccountSuspensionIsPlatformOnly(t *testing.T) {
	m, err := authzplan.ParseModel(DSL)
	if err != nil {
		t.Fatal(err)
	}
	term := func(typ, rel string) authzplan.Term {
		t.Helper()
		owner := m.Type(typ)
		if owner == nil {
			t.Fatalf("missing type %s", typ)
		}
		r := owner.Rel(rel)
		if r == nil || len(r.Terms) != 1 {
			t.Fatalf("expected one source for %s#%s", typ, rel)
		}
		return r.Terms[0]
	}
	if got := term("account", "identity_suspender"); got.Kind != authzplan.TermComputed || got.Computed != "super_admin" {
		t.Fatal("suspension must follow super_admin alone")
	}
	if got := term("account", "super_admin"); got.Kind != authzplan.TermTTU || got.TTUPointer != "cluster" || got.TTURelation != "any_admin" {
		t.Fatal("unexpected account administration source")
	}
	if got := term("cluster", "any_admin"); got.Kind != authzplan.TermComputed || got.Computed != "system_admin" {
		t.Fatal("unexpected cluster administrator source")
	}
}
