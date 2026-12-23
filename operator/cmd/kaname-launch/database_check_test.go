// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
)

func TestDatabaseAccessRequiresWritableTargetAndRoleBoundaries(t *testing.T) {
	const database = "Kaname-CI.v2"
	const user = "Kaname Pg Login@CI"
	runtime := databaseAccess{
		evidence: databaseEvidence{User: user},
		database: database, writable: true, directLogin: true, canUseTemporary: true,
	}
	migrator := databaseAccess{
		evidence: databaseEvidence{User: user, HasSchema: true},
		database: database, writable: true, directLogin: true, canUseTemporary: true,
		ownsDatabase: true, canCreateSchemas: true, canManageSchema: true, canPrepareMigrations: true,
	}
	for _, test := range []struct {
		name   string
		role   databaseRole
		change func(*databaseAccess)
		reason string
	}{
		{name: "cold runtime", role: runtimeDatabaseRole},
		{name: "role writer", role: roleWriterDatabaseRole},
		{name: "configured migrator", role: migratorDatabaseRole},
		{
			name: "migrator with a version table before application schema creation", role: migratorDatabaseRole,
			change: func(a *databaseAccess) {
				a.evidence.HasSchema = false
				a.canManageSchema = false
			},
		},
		{
			name: "readonly runtime", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.writable = false }, reason: "writable database",
		},
		{
			name: "readonly migrator", role: migratorDatabaseRole,
			change: func(a *databaseAccess) { a.writable = false }, reason: "writable database",
		},
		{
			name: "readonly role writer", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.writable = false }, reason: "writable database",
		},
		{
			name: "different database", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.database = strings.ToLower(database) }, reason: "writable database",
		},
		{
			name: "different login", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.evidence.User = strings.ToLower(user) }, reason: "configured direct login",
		},
		{
			name: "assumed session role", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.directLogin = false }, reason: "configured direct login",
		},
		{
			name: "elevated role writer", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.elevated = true }, reason: "elevated role attributes",
		},
		{
			name: "runtime without TEMPORARY", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.canUseTemporary = false }, reason: "requires TEMPORARY",
		},
		{
			name: "role writer without TEMPORARY", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.canUseTemporary = false }, reason: "requires TEMPORARY",
		},
		{
			name: "migrator without TEMPORARY", role: migratorDatabaseRole,
			change: func(a *databaseAccess) { a.canUseTemporary = false }, reason: "requires TEMPORARY",
		},
		{
			name: "runtime with database CREATE", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.canCreateSchemas = true }, reason: "permanent DDL privileges",
		},
		{
			name: "role writer with permanent schema privileges", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.canManageSchema = true }, reason: "permanent DDL privileges",
		},
		{
			name: "runtime with role membership", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.inheritsOrHasRoles = true }, reason: "no role memberships",
		},
		{
			name: "role writer granted to another role", role: roleWriterDatabaseRole,
			change: func(a *databaseAccess) { a.hasMembers = true }, reason: "granted to other roles",
		},
		{
			name: "runtime owns database even without CREATE", role: runtimeDatabaseRole,
			change: func(a *databaseAccess) { a.ownsDatabase = true }, reason: "permanent DDL privileges",
		},
		{
			name: "migrator with CREATE but no ownership", role: migratorDatabaseRole,
			change: func(a *databaseAccess) { a.ownsDatabase = false }, reason: "must own the database",
		},
		{
			name: "migrator without database CREATE", role: migratorDatabaseRole,
			change: func(a *databaseAccess) { a.canCreateSchemas = false }, reason: "requires database CREATE",
		},
		{
			name: "migrator without schema access", role: migratorDatabaseRole,
			change: func(a *databaseAccess) { a.canPrepareMigrations = false }, reason: "permission to prepare",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			access := runtime
			if test.role == migratorDatabaseRole {
				access = migrator
			}
			if test.change != nil {
				test.change(&access)
			}
			err := access.validate(database, user, test.role)
			if test.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("expected PostgreSQL admission failure containing %q, got %v", test.reason, err)
			}
		})
	}
}
