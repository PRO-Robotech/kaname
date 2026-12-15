// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// InteractiveClientConfig declares which audiences an administrator may select
// when creating an interactive OAuth client. An empty list disables selection.
type InteractiveClientConfig struct {
	AllowedAudiences []string `mapstructure:"allowed-audiences"`
}

func (c InteractiveClientConfig) Validate() error {
	seen := make(map[string]struct{}, len(c.AllowedAudiences))
	for _, audience := range c.AllowedAudiences {
		if audience == "" || strings.IndexFunc(audience, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) >= 0 {
			return errors.New("authn.interactive-client.allowed-audiences contains an empty audience or whitespace/control characters")
		}
		if _, exists := seen[audience]; exists {
			return fmt.Errorf("authn.interactive-client.allowed-audiences contains duplicate audience %q", audience)
		}
		seen[audience] = struct{}{}
	}
	return nil
}
