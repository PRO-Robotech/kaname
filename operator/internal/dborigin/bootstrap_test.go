// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package dborigin

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestBootstrapSQLEncodesInstallationUID(t *testing.T) {
	const uid = "installation-'$kaname_database_origin$';\\é"
	statement := BootstrapSQL(uid)
	const marker = "pg_catalog.decode('"
	_, encoded, found := strings.Cut(statement, marker)
	if !found {
		t.Fatal("origin SQL must decode the installation UID")
	}
	encoded, _, _ = strings.Cut(encoded, "'")
	decoded, err := hex.DecodeString(encoded)
	if err != nil || string(decoded) != uid {
		t.Fatalf("UID did not round-trip from the SQL literal: %q, %v", decoded, err)
	}
	if strings.Contains(statement, uid) || strings.Contains(statement, "__INSTALLATION_UID_HEX__") {
		t.Fatal("origin SQL must only interpolate the hexadecimal encoding")
	}
	if strings.Count(statement, "$kaname_database_origin$") != 2 {
		t.Fatal("origin SQL must contain a single dollar-quoted DO block")
	}
}

func TestProvisionedSQLBindsCreationIndependentlyOfDatabaseOrigin(t *testing.T) {
	const id = "6bf9ec10-f4eb-4ef1-a7a3-ad723749b6fa"
	const uid = "installation-'$kaname_database_origin$';\\é"
	statement, err := ProvisionedSQL(uid, id)
	if err != nil {
		t.Fatal(err)
	}
	ordinary := BootstrapSQL(uid)
	const random = "pg_catalog.gen_random_uuid()"
	literal := "'" + id + "'::pg_catalog.uuid"
	if strings.Count(statement, literal) != 1 || strings.Contains(statement, uid) ||
		strings.Contains(statement, "__PROVISIONING_ID_EXPRESSION__") ||
		strings.Count(statement, random) != 1 || strings.Replace(statement, literal, random, 1) != ordinary {
		t.Fatal("creation ID must only replace the independent provisioning expression")
	}
	for _, bad := range []string{"", strings.ToUpper(id), id + "'", id + "\n", strings.Replace(id, "-4", "-1", 1),
		strings.Replace(id, "-a", "-0", 1), "00000000-0000-0000-0000-000000000000"} {
		if stmt, err := ProvisionedSQL(uid, bad); err == nil || stmt != "" {
			t.Fatal("invalid creation ID produced a bootstrap command")
		}
	}
	if stmt, err := ProvisionedSQL("", id); err == nil || stmt != "" {
		t.Fatal("empty installation UID produced a bootstrap command")
	}
}
