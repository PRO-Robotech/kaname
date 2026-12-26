// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// Run each production catalog check separately. An early rejection by the
// issuer must not mask an enrollment or Project.Create check accepting drift.
const (
	PersonalIssuerCheckForTest  = personalBootstrapIssuerReadinessSQL
	PersonalProjectCheckForTest = projectCreationGen1ReadinessSQL
	PersonalOwnerCheckForTest   = projectCreateGen1OwnerContractSQL
)
