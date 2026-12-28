// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package dborigin

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

//go:embed bootstrap.sql
var bootstrapSQL string

var provisioningIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ValidProvisioningID admits only canonical UUIDv4 IDs generated for initdb.
func ValidProvisioningID(id string) bool {
	return provisioningIDPattern.MatchString(id)
}

// BootstrapSQL records the origin of a database immediately after it is
// created by its owner or a superuser. This unbound record cannot prove
// that the operator created a particular CNPG Cluster.
func BootstrapSQL(installationUID string) string {
	return bootstrapStatement(installationUID, "pg_catalog.gen_random_uuid()")
}

// ProvisionedSQL ties a new initdb to a single Cluster creation attempt.
// This ID is independent of the materialized UUID refreshed by pg_restore.
func ProvisionedSQL(installationUID, provisioningID string) (string, error) {
	if installationUID == "" || !ValidProvisioningID(provisioningID) {
		return "", errors.New("database origin requires an installation UID and a canonical creation UUID")
	}
	return bootstrapStatement(installationUID, "'"+provisioningID+"'::pg_catalog.uuid"), nil
}

func bootstrapStatement(installationUID, idExpression string) string {
	// Hex preserves the UID without letting it terminate a SQL literal or the
	// enclosing dollar-quoted command.
	return strings.NewReplacer(
		"__INSTALLATION_UID_HEX__", hex.EncodeToString([]byte(installationUID)),
		"__PROVISIONING_ID_EXPRESSION__", idExpression,
	).Replace(bootstrapSQL)
}
