// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/jackc/pgx/v5/pgconn"
)

// Только закрытый результат финальной проверки полномочий получает публичный
// отказ. Общие ошибки SQL ACL и ошибки источников сохраняют исходную причину.
func (s *resourceRegistrationStage) finalAuthorityError(err error) error {
	var pgerr *pgconn.PgError
	if s == nil || !errors.As(err, &pgerr) || pgerr.Code != "42501" {
		return err
	}
	switch pgerr.ConstraintName {
	case "resource_registration_initial_labels_apply_denied":
		return authzguard.PermissionDenied()
	case "resource_registration_authority_denied":
		return s.registration.accountRefusal(authzguard.PermissionDenied())
	default:
		return err
	}
}
