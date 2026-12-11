// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package domain

// RegistrationAccountWriter — явное назначение установки, никогда не значение
// по умолчанию при создании аккаунта. ID переживают удаление выдачи в прикладном реестре.
type RegistrationAccountWriter struct {
	AssignmentID              string                     `mapstructure:"assignment_id" yaml:"assignment_id"`
	AccountID                 string                     `mapstructure:"account_id" yaml:"account_id"`
	Module                    string                     `mapstructure:"module" yaml:"module"`
	InitialRegistrationScopes []RegistrationInitialScope `mapstructure:"initial_registration_scopes" yaml:"initial_registration_scopes,omitempty" json:"initial_registration_scopes,omitempty"`
}

// RegistrationInitialScope задаёт точные типы для первичной регистрации в проекте.
type RegistrationInitialScope struct {
	ProjectID     string   `mapstructure:"project_id" yaml:"project_id" json:"project_id"`
	ResourceTypes []string `mapstructure:"resource_types" yaml:"resource_types" json:"resource_types"`
}

const (
	MaxInitialRegistrationProjects        = 32
	MaxInitialRegistrationTypesPerProject = 16
	MaxInitialRegistrationTypeLength      = 128
)

// IsInitialRegistrationType проверяет каноническую форму типа и приставку
// модуля. Живое владение ресурсом проверяется по каталогу при регистрации.
func IsInitialRegistrationType(dotted, catalogModule string) bool {
	module, resource, ok := splitDottedType(dotted)
	return ok && len(dotted) <= MaxInitialRegistrationTypeLength && module == catalogModule &&
		IsWellFormedModuleName(module) && ruleResRe.MatchString(resource)
}

// DisabledRegistrationModule хранит решение оператора при первом обновлении для
// существующих объектов, чей модуль намеренно не включён для этого аккаунта.
type DisabledRegistrationModule struct {
	AccountID string `mapstructure:"account_id" yaml:"account_id"`
	Module    string `mapstructure:"module" yaml:"module"`
	Reason    string `mapstructure:"reason" yaml:"reason"`
}
