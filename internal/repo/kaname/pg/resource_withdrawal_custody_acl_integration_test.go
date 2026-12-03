// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProjectWithdrawalCustodyRuntimeHasNoTableAccess(t *testing.T) {
	r, _ := writerProtocolRigBeforePreparation(t)
	assertCustodyPrivate := func() {
		t.Helper()
		var custodyAccess, ordinaryRead bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
 (has_table_privilege(current_user,'kaname.authority_resource_withdrawal_custody',
   'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
  OR has_any_column_privilege(current_user,'kaname.authority_resource_withdrawal_custody',
   'SELECT,INSERT,UPDATE,REFERENCES')),
 has_table_privilege(current_user,'kaname.projects','SELECT')`).Scan(&custodyAccess, &ordinaryRead))
		require.False(t, custodyAccess)
		require.True(t, ordinaryRead)
	}
	assertCustodyPrivate()
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)
	assertCustodyPrivate()
}
