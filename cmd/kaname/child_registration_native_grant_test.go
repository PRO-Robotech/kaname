// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

func childNativePerson(t *testing.T, f *installationNativeWorld, name string) *ceremonyWorld {
	t.Helper()
	person := &ceremonyWorld{t: t, id: name, ctx: f.given.ctx, pool: f.given.pool, logs: &lockedBuffer{}}
	person.seedPerson()
	person.markPerson()
	person.session = person.seedSession("2")
	f.secrets = append(f.secrets, person.session.bearer.CookieValue())
	return person
}

func exchangeChildNativePerson(t *testing.T, f *installationNativeWorld, person *ceremonyWorld) *installruntime.VerifiedOperator {
	t.Helper()
	operator, err := f.wire.ExchangeOperator(f.given.ctx, installruntime.OperatorGiven{
		UserID: string(person.user), SessionID: string(person.session.id), SessionBearer: person.session.bearer.CookieValue(),
		ClientID: f.given.ic1.rec.ClientID, ClientSecret: f.given.ic1.secret, RedirectURI: lineA1R,
	})
	require.NoError(t, err)
	f.secrets = append(f.secrets, operator.Bearer())
	return operator
}

func checkChildNativeRelation(t require.TestingT, f *installationNativeWorld, operator *installruntime.VerifiedOperator,
	objectType, id, action, relation string,
) bool {
	ctx, cancel := context.WithTimeout(f.given.ctx, time.Second)
	defer cancel()
	request := map[string]any{
		"subject": "user:" + operator.UserID(), "resource": map[string]any{"type": objectType, "id": id}, "action": action,
	}
	if relation != "" {
		request["requiredRelation"] = relation
	}
	var response iamv1.AuthorizeCheckResponse
	var raw json.RawMessage
	code, err := f.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", operator.Bearer(), request, &raw)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.NoError(t, protojson.Unmarshal(raw, &response))
	return response.Allowed
}

// Declare the issuer role before the fixture starts its asynchronous project and binding writes.
func createNativeChildIssuerRole(t *testing.T, f *installationNativeWorld, effectRole string) string {
	t.Helper()
	role := f.ridOperation(t, http.MethodPost, "/iam/v1/roles", f.operator.Bearer(), map[string]any{
		"name":           "child_effect_issuer",
		"definitionTier": map[string]string{"tierType": "iam.account", "tierId": f.tenantID},
		"rules": []map[string]any{
			{"module": "iam", "resources": []string{"accessBinding"}, "verbs": []string{"create"}},
			{"module": "iam", "resources": []string{"role"}, "verbs": []string{"bind"}, "resourceNames": []string{effectRole, domain.OwnerRoleID}},
		},
	}, 0)
	var metadataAny anypb.Any
	require.NoError(t, protojson.Unmarshal(f.ridOperatorPrimary(t, role).Metadata, &metadataAny))
	var issuerRole iamv1.CreateRoleMetadata
	require.NoError(t, metadataAny.UnmarshalTo(&issuerRole))
	require.NotEmpty(t, issuerRole.GetRoleId())
	return issuerRole.GetRoleId()
}

func requireNativeChildHeldGrant(t *testing.T, f *installationNativeWorld, client iamv1.ChildRegistrationServiceClient,
	registrar, recipient *installruntime.VerifiedOperator, registrarRole, effectRole, issuerRole string, scene nativeRegisteredChild,
) {
	t.Helper()
	const childType, childModel = "registry.childProbeChildren", "registry_child_probe_child"
	const parentType, parentModel = "registry.childProbeContainers", "registry_child_probe_container"
	ctx := f.given.ctx
	var ownerCarriers int
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT count(*)
 FROM ONLY kaname.access_bindings b
 JOIN ONLY kaname.access_binding_subjects s ON (s.binding_id,s.resource_type,s.resource_id)=(b.id,b.resource_type,b.resource_id)
 JOIN ONLY kaname.accounts a ON a.id=b.resource_id AND a.owner_user_id=s.subject_id
 JOIN ONLY kaname.roles r ON r.id=b.role_id
 WHERE (b.resource_type,b.resource_id,b.scope)=('account',$1,$2)
  AND (b.subject_type,b.subject_id)=(s.subject_type,s.subject_id) AND (s.subject_type,s.subject_id)=('user',$3)
  AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.narrowed_at IS NULL AND b.expires_at IS NULL
  AND b.target='{"allInScope":true}'::jsonb AND b.deletion_protection
  AND r.id=$4 AND r.name='owner' AND r.is_system AND r.live AND r.owner_module IS NULL`,
		f.tenantID, domain.ScopeAccount, f.operator.UserID(), domain.OwnerRoleID).Scan(&ownerCarriers))
	require.Equal(t, 1, ownerCarriers, "the tenant must already hold its protected built-in owner binding")
	bindRoles := []string{effectRole, domain.OwnerRoleID}

	parentBinding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": registrar.UserID(), "roleId": registrarRole,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"resources": map[string]any{"resources": []map[string]string{
			{"type": parentType, "id": scene.parent},
		}}},
	}, 0))
	effectBinding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": recipient.UserID(), "roleId": effectRole,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"allInScope": struct{}{}},
	}, 0))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		check, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var parentHeld, effectReady bool
		require.NoError(c, f.given.pool.QueryRow(check, `SELECT
 EXISTS(SELECT FROM kaname.access_binding_emitted_tuples e
  JOIN kaname.relation_fact f ON f.object_type=$3 AND f.object_id=$4 AND f.relation=e.relation AND f.subject=e.fga_user
  WHERE e.binding_id=$1 AND e.fga_user=$5 AND e.object=$3||':'||$4 AND e.relation='child_registrar' AND e.source='member'),
 EXISTS(SELECT FROM kaname.access_bindings b JOIN kaname.access_binding_subjects bs ON bs.binding_id=b.id
  JOIN kaname.role_verb v ON v.role_id=b.role_id AND v.object_type=$6 AND v.verb='get'
  JOIN kaname.role_rule_selectors s ON s.role_id=b.role_id AND s.object_types @> ARRAY[$6::text]
  WHERE b.id=$2 AND b.status='ACTIVE' AND b.revoked_at IS NULL AND bs.subject_type='user' AND bs.subject_id=$7)`,
			parentBinding, effectBinding, parentModel, scene.parent, "user:"+registrar.UserID(), childType, recipient.UserID()).
			Scan(&parentHeld, &effectReady))
		require.True(c, parentHeld)
		require.True(c, effectReady)
	}, 30*time.Second, 50*time.Millisecond)
	heldParent := func() bool {
		return checkChildNativeRelation(t, f, registrar, parentModel, scene.parent, parentType+".get", "child_registrar")
	}
	require.True(t, heldParent())

	child := scene.parent + "/held-grant"
	require.False(t, checkChildNativeRelation(t, f, recipient, childModel, child, childType+".get", ""))
	bearer := registrar.Bearer()
	authenticated := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	request := &iamv1.RegisterChildRequest{ResourceType: childType, ResourceId: child}
	payload := map[string]string{"resourceType": childType, "resourceId": child}
	_, err := client.Register(authenticated, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	code, raw := f.ridRequest(t, http.MethodPost, "/iam/v1/childRegistrations:register", bearer, payload)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"code":7,"message":"permission denied","details":[]}`, string(raw))
	requireNativeChildGrantAbsence(t, f, childType, childModel, child, registrar.UserID(), 2)

	// This is the only authority change for the same authenticated actor.
	// Both the recipient's effect and the pre-existing owner binding select the new Child.
	issuerBinding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": registrar.UserID(), "roleId": issuerRole,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"allInScope": struct{}{}},
	}, 0))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		check, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var held bool
		var createRules int
		var boundRoles []string
		require.NoError(c, f.given.pool.QueryRow(check, `SELECT
 EXISTS(SELECT FROM ONLY kaname.access_bindings b
  JOIN ONLY kaname.access_binding_subjects s ON (s.binding_id,s.resource_type,s.resource_id)=(b.id,b.resource_type,b.resource_id)
  WHERE b.id=$1 AND b.role_id=$2 AND (b.resource_type,b.resource_id,b.scope)=('account',$3,$4)
   AND (s.subject_type,s.subject_id)=('user',$5) AND b.target='{"allInScope":true}'::jsonb
   AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.expires_at IS NULL AND b.grant_capability_version=1),
 (SELECT count(*) FROM ONLY kaname.role_create_binding_rule WHERE role_id=$2),
 ARRAY(SELECT bound_role_id FROM ONLY kaname.role_bind_role_rule WHERE role_id=$2)`,
			issuerBinding, issuerRole, f.tenantID, domain.ScopeAccount, registrar.UserID()).
			Scan(&held, &createRules, &boundRoles))
		require.True(c, held, "issuer authority must belong to the ordinary registrar at the tenant scope")
		require.Equal(c, 1, createRules)
		require.ElementsMatch(c, bindRoles, boundRoles, "issuer role must name exactly the two held carriers")
	}, 30*time.Second, 50*time.Millisecond)
	require.True(t, heldParent())
	requireNativeAuthority(t, f.given, "user", registrar.UserID(), 0)

	created, err := client.Register(authenticated, request)
	if status.Code(err) == codes.PermissionDenied {
		var total, grantDenied, finalDenied int
		auditErr := f.given.pool.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE event_payload->>'reason'='grant_denied'),
 count(*) FILTER (WHERE event_payload->>'reason'='final_permission_denied')
 FROM kaname.audit_outbox WHERE event_type='iam.child_registration.refused' AND event_payload->>'actor'=$1`,
			"user:"+registrar.UserID()).Scan(&total, &grantDenied, &finalDenied)
		if auditErr == nil {
			t.Logf("refusals after held issuer grant: total=%d grant_denied=%d final_permission_denied=%d", total, grantDenied, finalDenied)
		} else {
			t.Log("could not read the held issuer grant refusal audit")
		}
	}
	require.NoError(t, err)
	require.NotNil(t, created.GetVersion())
	require.NoError(t, created.GetVersion().CheckValid())
	var persisted time.Time
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT source_version FROM kaname.authority_child_creation
 WHERE child_type=$1 AND child_id=$2 AND user_id=$3`, childType, child, registrar.UserID()).Scan(&persisted))
	require.True(t, persisted.Equal(created.GetVersion().AsTime()))
	require.True(t, checkChildNativeRelation(t, f, recipient, childModel, child, childType+".get", ""))
	var page struct {
		Subjects []string
	}
	checked, err := f.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:listSubjects", f.operator.Bearer(), map[string]any{
		"resource": map[string]string{"type": childModel, "id": child}, "action": childType + ".get",
		"subjectTypeFilter": "user", "pageSize": 100,
	}, &page)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, checked)
	require.Contains(t, page.Subjects, "user:"+recipient.UserID())
	code, raw = f.ridRequest(t, http.MethodPost, "/iam/v1/childRegistrations:register", bearer, payload)
	require.Equal(t, http.StatusOK, code)
	var replay iamv1.RegisterChildResponse
	require.NoError(t, protojson.Unmarshal(raw, &replay))
	require.NotNil(t, replay.GetVersion())
	require.True(t, persisted.Equal(replay.GetVersion().AsTime()))
	var creations int
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT count(*) FROM kaname.authority_child_creation
 WHERE child_type=$1 AND child_id=$2`, childType, child).Scan(&creations))
	require.Equal(t, 1, creations)

	// The tenant-cascade probe must start without the explicit issuer grant.
	revoked := f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings/"+issuerBinding+":revoke", f.operator.Bearer(), map[string]any{}, 0)
	require.Equal(t, issuerBinding, f.ridOperatorID(t, revoked))
	var issuerRevoked bool
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_bindings
 WHERE id=$1 AND role_id=$2 AND status='REVOKED' AND revoked_at IS NOT NULL)`,
		issuerBinding, issuerRole).Scan(&issuerRevoked))
	require.True(t, issuerRevoked, "temporary issuer binding must be revoked before the tenant-cascade probe")
	require.True(t, checkChildNativeRelation(t, f, recipient, childModel, child, childType+".get", ""))
}

func requireNativeChildGrantAbsence(t *testing.T, f *installationNativeWorld, childType, childModel, child, actor string, wantedRefusals int) {
	t.Helper()
	var changes, refusals int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
 (SELECT count(*) FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2)+
 (SELECT count(*) FROM kaname.resource_parent_edge WHERE object_type=$3 AND object_id=$2)+
 (SELECT count(*) FROM kaname.resource_registration_scope WHERE object_type=$3 AND object_id=$2)+
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type=$3 AND object_id=$2)+
 (SELECT count(*) FROM kaname.authority_child_creation WHERE child_type=$1 AND child_id=$2)+
 (SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'=$3||':'||$2)+
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type=$1 AND object_id=$2)+
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_payload#>>'{object,id}'=$2),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.child_registration.refused'
   AND event_payload->>'actor'=$4 AND event_payload->>'reason'='grant_denied')`,
		childType, child, childModel, "user:"+actor).Scan(&changes, &refusals))
	require.Zero(t, changes)
	require.Equal(t, wantedRefusals, refusals)
}

func requireNativeChildTenantCascadeGrant(t *testing.T, f *installationNativeWorld, client iamv1.ChildRegistrationServiceClient,
	registrar, recipient *installruntime.VerifiedOperator, tenantRole string, scene nativeRegisteredChild,
) {
	t.Helper()
	const childType, childModel = "registry.childProbeTenantChildren", "registry_child_probe_tenant_child"
	ctx := f.given.ctx
	// The standard cascade reaches a real canonical cluster administrator.
	// The registrar remains an ordinary user of this tenant throughout.
	var clusterGrant bool
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM kaname.cluster_admin_grants g JOIN kaname.relation_fact f
  ON f.object_type='cluster' AND f.object_id=g.cluster_id AND f.relation='system_admin'
   AND f.subject=g.subject_type||':'||g.subject_id AND f.condition_name=''
 WHERE g.subject_type='user' AND g.subject_id=$1 AND (g.granted_until IS NULL OR g.granted_until>now()))`,
		f.operator.UserID()).Scan(&clusterGrant))
	require.True(t, clusterGrant)
	parentAllowed := func() bool {
		return checkChildNativeRelation(t, f, registrar, "registry_child_probe_container", scene.parent,
			"registry.childProbeContainers.get", "child_registrar")
	}
	require.True(t, parentAllowed())
	requireNativeAuthority(t, f.given, "user", registrar.UserID(), 0)
	child := scene.parent + "/tenant-grant"
	request := &iamv1.RegisterChildRequest{ResourceType: childType, ResourceId: child}
	bearer := registrar.Bearer()
	authenticated := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	require.False(t, checkChildNativeRelation(t, f, recipient, childModel, child, childType+".get", ""))
	_, err := client.Register(authenticated, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	requireNativeChildGrantAbsence(t, f, childType, childModel, child, registrar.UserID(), 3)

	adminBinding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": registrar.UserID(), "roleId": tenantRole,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"allInScope": struct{}{}},
	}, 0))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		check, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var held bool
		require.NoError(c, f.given.pool.QueryRow(check, `SELECT EXISTS(
 SELECT FROM kaname.access_bindings b
 JOIN kaname.access_binding_emitted_tuples e ON e.binding_id=b.id
 JOIN kaname.relation_fact f ON f.object_type='account' AND f.object_id=b.resource_id
  AND f.relation=e.relation AND f.subject=e.fga_user
 WHERE b.id=$1 AND b.role_id=$2 AND b.status='ACTIVE' AND b.revoked_at IS NULL
  AND b.resource_type='account' AND b.resource_id=$3 AND e.object='account:'||$3
  AND e.relation='admin' AND e.fga_user=$4)`, adminBinding, tenantRole, f.tenantID, "user:"+registrar.UserID()).Scan(&held))
		require.True(c, held)
	}, 30*time.Second, 50*time.Millisecond)
	require.True(t, parentAllowed())
	requireNativeAuthority(t, f.given, "user", registrar.UserID(), 0)

	created, err := client.Register(authenticated, request)
	require.NoError(t, err)
	require.NotNil(t, created.GetVersion())
	require.True(t, checkChildNativeRelation(t, f, recipient, childModel, child, childType+".get", ""))
	require.True(t, checkChildNativeRelation(t, f, f.operator, childModel, child, childType+".get", "super_admin"))
	code, raw := f.ridRequest(t, http.MethodPost, "/iam/v1/childRegistrations:register", bearer, map[string]string{
		"resourceType": childType, "resourceId": child,
	})
	require.Equal(t, http.StatusOK, code)
	var replay iamv1.RegisterChildResponse
	require.NoError(t, protojson.Unmarshal(raw, &replay))
	require.NotNil(t, replay.GetVersion())
	require.True(t, created.GetVersion().AsTime().Equal(replay.GetVersion().AsTime()))
	var saved time.Time
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT source_version FROM kaname.authority_child_creation
 WHERE child_type=$1 AND child_id=$2 AND user_id=$3`, childType, child, registrar.UserID()).Scan(&saved))
	require.True(t, saved.Equal(created.GetVersion().AsTime()))
}
