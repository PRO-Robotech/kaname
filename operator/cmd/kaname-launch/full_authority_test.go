// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestInitializerAuthorityMode(t *testing.T) {
	for _, test := range []struct {
		name, value, want string
		present, valid    bool
	}{
		{name: "legacy", valid: true},
		{name: "full", value: "FULL", want: "FULL", present: true, valid: true},
		{name: "explicit-empty", present: true},
		{name: "explicit-gen1", value: "Gen1", present: true},
		{name: "wrong-case", value: "full", present: true},
		{name: "untrimmed", value: " FULL", present: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := initializerAuthorityMode(test.value, test.present)
			if got != test.want || (err == nil) != test.valid {
				t.Fatalf("authority mode=%q error=%v", got, err)
			}
		})
	}
}

func TestFullAuthorityOrigin(t *testing.T) {
	previous := fullInitializerPrefix + strings.Repeat("f", 64)
	current := fullInitializerPrefix + strings.Repeat("a", 64)
	for _, test := range []struct {
		name, mode, phase, uid, id, revision string
		want                                 error
	}{
		{"fresh", "FULL", "created", "uid", "id", "", nil},
		{"foreign-uid", "FULL", "created", "foreign", "id", "", errFullAuthorityOrigin},
		{"foreign-provisioning", "FULL", "created", "uid", "wrong", "", errFullAuthorityOrigin},
		{"resume-start", "FULL", "started", "uid", "id", current, nil},
		{"resume-migrations", "FULL", "migrated", "uid", "id", current, nil},
		{"different-incomplete-revision", "FULL", "migrated", "uid", "id", previous, errFullAuthorityOrigin},
		{"replacement-release", "FULL", "consumed", "uid", "id", previous, nil},
		{"retired-full", "FULL", "retired", "uid", "id", current, errFullAuthorityOrigin},
		{"invalid-full-stamp", "FULL", "consumed", "uid", "id", "FULL:not-a-revision", errFullAuthorityOrigin},
		{"gen1-to-full", "FULL", "consumed", "uid", "id", strings.TrimPrefix(current, fullInitializerPrefix), errFullAuthorityOrigin},
		{"full-to-gen1", "", "consumed", "uid", "id", previous, errFullAuthorityOrigin},
		{"incomplete-full-to-gen1", "", "migrated", "uid", "id", current, errFullAuthorityOrigin},
		{"gen1-legacy", "", "consumed", "uid", "id", strings.TrimPrefix(current, fullInitializerPrefix), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			bootstrap := operationBootstrap{authorityMode: test.mode, uid: "uid", provisioningID: "id", revision: current}
			if err := bootstrap.checkAuthorityOrigin(test.phase, test.uid, test.revision, test.id); !errors.Is(err, test.want) {
				t.Fatalf("authority origin error=%v, want=%v", err, test.want)
			}
		})
	}
}

func TestFullAuthorityStages(t *testing.T) {
	for _, test := range []struct {
		name, phase, enforcement string
		required, staged         int
		want                     fullAuthorityStage
	}{
		{"fresh", "uninitialized", "compatibility", 1, 1, fullAuthorityUninitialized},
		{"after-bootstrap", "prepared", "compatibility", 1, 1, fullAuthorityBootstrapped},
		{"after-full-stage", "prepared", "compatibility", 1, 2, fullAuthorityPrepared},
		{"after-full-activation", "active", "strict", 2, 2, fullAuthorityActive},
		{"active-gen1", "active", "strict", 1, 1, 0},
		{"transition", "transition", "strict", 2, 2, 0},
		{"active-mixed", "active", "strict", 1, 2, 0},
		{"prepared-active-contract", "prepared", "compatibility", 2, 2, 0},
		{"active-compatibility", "active", "compatibility", 2, 2, 0},
		{"unknown-contract", "active", "strict", 2, 3, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectFullAuthorityStage(test.phase, test.enforcement, test.required, test.staged)
			if got != test.want || (err == nil) != (test.want != 0) {
				t.Fatalf("authority stage=%d, error=%v", got, err)
			}
		})
	}
}

func TestFullAuthorityHandoffPreservesGen1WireFormat(t *testing.T) {
	for _, mode := range []string{"", "FULL"} {
		t.Run("mode-"+mode, func(t *testing.T) {
			t.Setenv(initializerAuthorityModeEnv, "inherited-mode")
			handoff := managedAuthorityHandoff{AuthorityMode: mode, fullOriginConsumed: true, fullApprovalID: "local-result"}
			command, err := newAuthorityCommand(t.Context(), &handoff, "owner", "writer", "verify-full", "--image-only")
			if err != nil {
				t.Fatal(err)
			}
			var values map[string]json.RawMessage
			for _, entry := range command.Environ() {
				key, value, _ := strings.Cut(entry, "=")
				if key == initializerAuthorityModeEnv {
					t.Fatal("authority CLI inherited the launcher's profile environment")
				}
				if key == managedAuthorityEnv {
					if err := json.Unmarshal([]byte(value), &values); err != nil {
						t.Fatal("invalid handoff encoding")
					}
				}
			}
			if values == nil {
				t.Fatal("missing authority handoff")
			}
			const legacyFieldCount = 4
			actual := values["authorityMode"]
			if mode == "" && (actual != nil || len(values) != legacyFieldCount) {
				t.Fatal("the legacy handoff gained a field")
			}
			if mode == "FULL" && (string(actual) != `"FULL"` || len(values) != legacyFieldCount+1) {
				t.Fatal("the FULL handoff did not carry exactly one additional field")
			}
		})
	}
	if _, err := newAuthorityCommand(t.Context(), &managedAuthorityHandoff{AuthorityMode: "other"}, "owner", "writer", "verify"); !errors.Is(err, errInitializerAuthorityMode) {
		t.Fatal("unknown managed authority mode was accepted")
	}
}

func TestFullSeedApprovalReceipt(t *testing.T) {
	const validID = "2198ccdd-02ca-46c1-a77a-37de3e7f4630"
	const valid = `{"action":"stage-module-seed","status":"staged","module":"iam","selection":"image-own","approval_id":"` + validID + `","writer_contract":2}`
	if got, err := fullSeedApprovalID([]byte(valid + "\n")); err != nil || got != validID {
		t.Fatalf("FULL seed approval=%q, error=%v", got, err)
	}
	for _, bad := range []string{
		"",
		valid + "\n" + valid,
		strings.Replace(valid, "staged", "seed-absent", 1),
		strings.Replace(valid, "image-own", "delivered", 1),
		strings.Replace(valid, `"writer_contract":2`, `"writer_contract":1`, 1),
		strings.Replace(valid, validID, "00000000-0000-0000-0000-000000000000", 1),
	} {
		if got, err := fullSeedApprovalID([]byte(bad)); got != "" || !errors.Is(err, errFullAuthorityState) {
			t.Fatal("invalid receipt confirmed a FULL seed")
		}
	}
}
