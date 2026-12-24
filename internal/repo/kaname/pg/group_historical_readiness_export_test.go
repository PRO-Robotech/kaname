// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import "context"

// RegistryGroupReadyForTest checks the exact installer and exports available
// at the historical Registry boundary, before operation admissions existed.
func RegistryGroupReadyForTest(ctx context.Context, base *EnrolledBindingMetadataWriter) (bool, error) {
	const registryWriter = groupGen1BaseWriterFunctions + `,
  ('kaname.authority_group_gen1_metadata_install_v1()','0e148361954c9ed89dffdeec1ef05aa43b407a40ede094aa37be155b08cacd44','plpgsql','v','void',false,false)`
	const query = groupGen1ContractStart + groupGen1GuardFunctions + "," + registryWriter + groupGen1EnrollmentEnd
	var ready bool
	err := base.policy.repo.master.QueryRow(ctx, query, base.runtimeOID, base.runtimeName).Scan(&ready)
	return ready, err
}
