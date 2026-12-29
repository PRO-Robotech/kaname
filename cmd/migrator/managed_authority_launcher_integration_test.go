// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import "testing"

func TestManagedAuthorityRealLauncherPostgreSQL(t *testing.T) {
	dsn := startManagedUpPostgreSQL(t)
	root, binary, marker := buildManagedUpLauncherTestFixture(t)
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedAuthorityWithRealMigrator")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedFullAuthority")
}
