// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func rid03BothModes(t *testing.T, systemClass bool, run func(*testing.T, *ridLifecycleWorld)) {
	ridLifecycleBothModes(t, systemClass, nativeWorldOptions{}, run)
}

func ridBothModesWithSettledKeys(t *testing.T, systemClass bool, run func(*testing.T, *ridLifecycleWorld)) {
	ridLifecycleBothModes(t, systemClass, nativeWorldOptions{}, run)
}

func ridLifecycleBothModes(t *testing.T, systemClass bool, options nativeWorldOptions, run func(*testing.T, *ridLifecycleWorld)) {
	t.Helper()
	for _, mode := range []string{"S1", "S2"} {
		t.Run(mode, func(t *testing.T) { run(t, newRIDLifecycleWorldConfigured(t, mode, systemClass, nil, options)) })
	}
}
func ridNativeDelegatedGrant(t *testing.T) {
	ridBothModesWithSettledKeys(t, false, func(t *testing.T, w *ridLifecycleWorld) {
		u := w.f.prepareRIDGrantee(t, w.f.tenantID, "rid-grantee")
		g := w.grant(t, w.bindingInput("service_account", u, w.pull, "registry.registries", w.object))
		require.Equal(t, w.gd.Id, g.DelegationId)
		require.NotEqual(t, w.issuer.ID, w.f.creator.ID)
		rid03PublicDelegatedGrant(t, w)
	})
}
func ridNativeDelegatedAxis(t *testing.T, axis string) {
	t.Helper()
	// Each pair owns a fresh installation. Its exact journal comparisons
	// must not inherit aging subject-change records from two other axes.
	ridBothModesWithSettledKeys(t, false, func(t *testing.T, w *ridLifecycleWorld) {
		u := w.f.ridSA(t, w.f.tenantID, "rid-"+strings.ToLower(axis)+"-twin")
		body := rid03OutsideAxisRequest(t, w, axis, u)
		w.denied(t, "/iam/v1/accessBindings", w.issuerToken, body)
		w.grant(t, w.bindingInput("service_account", u, w.pull, "registry.registries", w.object))
		rid03PublicDelegatedAxis(t, w, axis)
	})
}
func ridNativeIssuerCannotDelegate(t *testing.T) {
	ridBothModesWithSettledKeys(t, false, func(t *testing.T, w *ridLifecycleWorld) {
		f := w.f
		other := ""
		if len(w.accounts) > 1 {
			for _, account := range w.accounts {
				if account != f.tenantID {
					other = account
					break
				}
			}
			require.NotEmpty(t, other, "FIXTURE_NOT_ACCEPTED: existing account census has no other account")
		} else {
			other = f.ridOperatorID(t, f.ridOperation(t, "POST", "/iam/v1/accounts", f.operator.Bearer(), map[string]any{"name": "rid-other-account"}, 0))
		}
		require.NotEqual(t, f.tenantID, other)
		// Свежая штатная SA делает пару отсутствующей даже в S2, где уже
		// установлена собственная пара I во всех учётных записях снимка. Полезная нагрузка побайтно одинакова.
		delegate := f.ridSA(t, other, "rid-explicit-delegate")
		body := w.gdCreateBody(other, delegate)
		w.denied(t, "/iam/v1/grantDelegations", w.issuerToken, body)
		token := f.ridToken(t, f.creator)
		op := f.ridOperation(t, "POST", "/iam/v1/grantDelegations", token, body, 0)
		id := ridResponseID(t, f.ridPrimaryOutcome(t, f.given.ctx, op, "service_account", f.creator.ID))
		found := false
		for _, gd := range w.delegations(t, other) {
			if gd.Id == id {
				found = true
				require.Equal(t, delegate, gd.Delegate.Id)
				require.Equal(t, f.creator.ID, gd.DelegatedBy.Id)
			}
		}
		require.True(t, found)
		rid03PublicIssuerCannotDelegate(t, w, other)
	})
}
func ridNativeAnonymousClass(t *testing.T) {
	ridBothModesWithSettledKeys(t, true, func(t *testing.T, w *ridLifecycleWorld) {
		publicTargetReady := rid03PreparePublicAnonymousTarget(t, w)
		// Та же допустимая ось SYSTEM_CLASS, цель, роль, область и вызывающий. Меняется только
		// имя существующего класса. Издатель аутентифицирован в обоих запросах.
		body := w.bindingInput("system_class", "authenticated", w.pull, "registry.registries", w.object)
		w.denied(t, "/iam/v1/accessBindings", w.issuerToken, body)
		body["subjectId"] = "anonymous"
		w.grant(t, body)
		if publicTargetReady {
			rid03PublicAnonymousClass(t, w)
		}
	})
}
