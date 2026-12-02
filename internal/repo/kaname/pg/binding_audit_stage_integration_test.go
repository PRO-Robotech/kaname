// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBindingStageGlobalAuditUsesValidatedFallback(t *testing.T) {
	r := writerProtocolRig(t)
	foreign := stageSeedGroups(t, r, r.b, 3, "blue")
	binding := stageBinding(t, r, r.a, true)
	full, contract := fullContractActivate(t, r)
	r.repo = full
	r.ctx = contract.Context(r.ctx)

	ownerAudit := stageBarrier(t, "SELECT kaname.authority_binding_command_audit_v3(")
	close(ownerAudit.release)
	engine := bindingStageFullTraceEngine(t, r, ownerAudit)
	require.NoError(t, engine.ReconcileBinding(r.ctx, binding))
	require.NoError(t, engine.ReconcileBinding(r.ctx, binding))
	require.Zero(t, ownerAudit.pid.Load(), "global audit must not reserialize the owner snapshot")

	for _, group := range foreign {
		var audits int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type = 'iam.access_binding.containment_rejected'
   AND tenant_account_id = $1
   AND event_payload = jsonb_build_object('binding_id', $2::text, 'object_type', 'iam.group',
     'object_id', $3::text, 'scope_type', 'account', 'scope_id', $1::text, 'reason', 'not contained in scope')`,
			r.a, string(binding), group).Scan(&audits))
		require.Equal(t, 1, audits, "one exact audit row per rejected group")
	}
	require.Zero(t, stageCount(t, r, binding), "rejected groups gain no active membership")
}
