// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type bindingRejectionTrace struct {
	capturedGroupTrace
	captured, release sync.Once
	prepared          chan struct{}
	proceed           chan struct{}
	captures, applies int
	statementApplies  int
}

type bindingRejectionCaptureKey struct{}

func (t *bindingRejectionTrace) releaseStage() {
	t.release.Do(func() { close(t.proceed) })
}

func (t *bindingRejectionTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	ctx = t.capturedGroupTrace.TraceQueryStart(ctx, conn, q)
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_capture_rejections_v1(") {
		t.captures++
		return context.WithValue(ctx, bindingRejectionCaptureKey{}, true)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_apply_rejections_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_apply_rejections_v2(") {
		t.applies++
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_apply_rejections_v2(") {
		t.statementApplies++
	}
	return ctx
}

func (t *bindingRejectionTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	t.capturedGroupTrace.TraceQueryEnd(ctx, conn, q)
	if _, preparing := ctx.Value(bindingRejectionCaptureKey{}).(bool); preparing && q.Err == nil {
		t.captured.Do(func() {
			close(t.prepared)
			select {
			case <-t.proceed:
			case <-ctx.Done():
			}
		})
	}
}

type bindingRejectionMember struct {
	Key     [4]string `json:"key"`
	Version string    `json:"version"`
}

type bindingRejectionAudit struct {
	Tenant  string            `json:"tenant"`
	Payload map[string]string `json:"payload"`
}

func bindingRejectionEffects(t *testing.T, r protocolRig, id domain.AccessBindingID) ([]bindingRejectionMember, []bindingRejectionAudit) {
	t.Helper()
	var members []bindingRejectionMember
	var audits []bindingRejectionAudit
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
    coalesce((SELECT jsonb_agg(jsonb_build_object('key',jsonb_build_array(role_id,rule_fp,object_type,object_id),'version',xmin::text||ctid::text))
              FROM kaname.access_binding_target_members WHERE binding_id=$1 AND verification_status='REJECTED'),'[]'::jsonb),
    coalesce((SELECT jsonb_agg(jsonb_build_object('tenant',tenant_account_id,'payload',event_payload))
              FROM kaname.audit_outbox WHERE event_type='iam.access_binding.containment_rejected' AND event_payload->>'binding_id'=$1),'[]'::jsonb)`, id).Scan(&members, &audits))
	return members, audits
}

func checkBindingRejectionDiff(t *testing.T, raw []byte, id domain.AccessBindingID, tenant string, members []bindingRejectionMember, audits []bindingRejectionAudit) {
	t.Helper()
	var capture struct {
		Coordinates []struct{ Commands []reconcile.BindingCommand }
	}
	require.NoError(t, json.Unmarshal(raw, &capture))
	var expectedMembers [][4]string
	var expectedAudits []bindingRejectionAudit
	for _, coordinate := range capture.Coordinates {
		for _, command := range coordinate.Commands {
			for _, member := range command.Members {
				if member.VerificationStatus == domain.VerificationRejected {
					expectedMembers = append(expectedMembers, [4]string{string(member.RoleID), member.RuleFP, member.ObjectType, member.ObjectID})
				}
			}
			if command.Kind == "audit" {
				expectedAudits = append(expectedAudits, bindingRejectionAudit{Tenant: tenant, Payload: map[string]string{
					"binding_id": string(id), "object_type": command.Member.ObjectType, "object_id": command.Member.ObjectID,
					"scope_type": command.Scope.Type, "scope_id": command.Scope.ID, "reason": "not contained in scope",
				}})
			}
		}
	}
	require.NotEmpty(t, expectedMembers)
	require.NotEmpty(t, expectedAudits)
	actualMembers := make([][4]string, 0, len(members))
	for _, member := range members {
		actualMembers = append(actualMembers, member.Key)
	}
	require.ElementsMatch(t, expectedMembers, actualMembers)
	require.ElementsMatch(t, expectedAudits, audits)
}
