// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleidentity

import (
	"fmt"
	"strings"
)

const serviceSlot = "{service}"

// ServiceForm describes the service account in a declared roster entry.
// Only the exact namespace, account and verified issuer can authorize a peer.
type ServiceForm string

// SeedForm keeps the installation-independent module IDs stable.
const SeedForm ServiceForm = AccountPrefix + serviceSlot

func (f ServiceForm) Validate() error {
	s := string(f)
	prefix, suffix, found := strings.Cut(s, serviceSlot)
	if !found || prefix == "" || strings.Contains(suffix, serviceSlot) || !isAccountName(prefix+"a"+suffix) {
		return fmt.Errorf("invalid authn.service-name-form %q: expected a nonempty service account prefix and exactly one %s placeholder", s, serviceSlot)
	}
	return nil
}

func (f ServiceForm) service(account string) (string, bool) {
	prefix, suffix, found := strings.Cut(string(f), serviceSlot)
	if !found || prefix == "" {
		return "", false
	}
	rest, ok := strings.CutPrefix(account, prefix)
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, suffix)
	if !ok || !isAccountName(name) {
		return "", false
	}
	return name, true
}
