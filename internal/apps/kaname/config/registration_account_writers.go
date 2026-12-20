// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package config

import (
	"fmt"
	"reflect"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/go-viper/mapstructure/v2"
)

// Декларация nil запрещает боевой старт. Присутствующий пустой список assignments
// явно выбирает установку без включённых регистраторов.
type RegistrationAccountWritersConfig struct {
	// Оператор подтверждает, что вход обслуживает лишь редакция с контролем аккаунта.
	RetireClusterWriter bool                                `mapstructure:"retire-cluster-writer"`
	Assignments         []domain.RegistrationAccountWriter  `mapstructure:"assignments"`
	Disabled            []domain.DisabledRegistrationModule `mapstructure:"disabled"`
}

// A misspelled scope key must fail loading because omitting the list gives the
// assignment its legacy account-wide first-registration behavior.
func strictRegistrationWriterConfig(dc *mapstructure.DecoderConfig) {
	dc.ErrorUnused = true
	dc.WeaklyTypedInput = false
	dc.DecodeNil = true
	dc.DecodeHook = func(from, to reflect.Value) (any, error) {
		if to.Type() == reflect.TypeFor[[]domain.RegistrationInitialScope]() && from.Kind() == reflect.Slice && from.IsNil() {
			return nil, fmt.Errorf("initial_registration_scopes must be a list")
		}
		return from.Interface(), nil
	}
}

// ValidateRegistrationAccountWriters сохраняет различие пропущенного и явно пустого значения.
func (c Config) ValidateRegistrationAccountWriters() error {
	if c.RegistrationAccountWriters == nil {
		if c.AuthN.Mode.IsProduction() {
			return fmt.Errorf("registration-account-writers must be explicitly declared")
		}
		return nil
	}
	if c.RegistrationAccountWriters.Assignments == nil {
		return fmt.Errorf("registration-account-writers.assignments must be explicitly declared (an empty list disables registrars)")
	}
	return nil
}
