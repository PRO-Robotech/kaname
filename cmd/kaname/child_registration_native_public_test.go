// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
)

// Отдельно включаемый исходный кандидат приёмки. Skip не является доказательством
// kaname#1045: запуск требует зафиксированных native binary/migrator и отдельного
// evidence root действующего installation harness. Подмена principal запрещена.
func TestChildRegistrationNativePublicRESTAndGRPC(t *testing.T) {
	runChildRegistrationNative(t, false)
}

func TestPublishedChildRegistrationNativePublicRESTAndGRPC(t *testing.T) {
	runChildRegistrationNative(t, true)
}

func runChildRegistrationNative(t *testing.T, published bool) {
	t.Helper()
	if testing.Short() || os.Getenv("KANAME_CHILD_PUBLIC_ACCEPTANCE") != "1" {
		t.Skip("child registration requires an explicit native stand")
	}
	prepared := prepareNativeChildRegistration(t, published, true)
	f, scenes := prepared.world, prepared.scenes
	for i := range scenes {
		scene := &scenes[i]
		var response json.RawMessage
		code, err := f.wire.JSON(f.given.ctx, http.MethodPost, "/iam/v1/childRegistrations:register", f.operator.Bearer(),
			map[string]any{"resourceType": "registry.childProbeChildren", "resourceId": scene.child}, &response)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		var created iamv1.RegisterChildResponse
		require.NoError(t, protojson.Unmarshal(response, &created))
		require.NotNil(t, created.GetVersion())
		require.NoError(t, created.GetVersion().CheckValid())
		scene.version = created.GetVersion().AsTime()
		requireNativeRegisteredChild(t, f, *scene)
	}

	first, other := scenes[0], scenes[1]
	for _, extra := range []map[string]any{
		{"parentId": other.parent},
		{"parentChain": []string{"registry_child_probe_container:" + other.parent, "project:" + other.project, "account:" + f.tenantID}},
	} {
		extra["resourceType"], extra["resourceId"] = "registry.childProbeChildren", first.child
		before := readNativeChildFacts(t, f, scenes)
		var response json.RawMessage
		code, err := f.wire.JSON(f.given.ctx, http.MethodPost, "/iam/v1/childRegistrations:register", f.operator.Bearer(), extra, &response)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, code)
		require.JSONEq(t, `{"code":7,"message":"permission denied","details":[]}`, string(response))
		requireNativeChildFactsAfterDenial(t, f, scenes, before)
	}

	// Прямой публичный gRPC предъявляет только настоящий bearer.
	publicConn := nativePublicGRPC(t, filepath.Join(f.session.Root, "pki"), installruntime.DefaultNativePorts().PublicGRPC)
	ctx := metadata.AppendToOutgoingContext(f.given.ctx, "authorization", "Bearer "+f.operator.Bearer())
	replayed, err := iamv1.NewChildRegistrationServiceClient(publicConn).Register(ctx,
		&iamv1.RegisterChildRequest{ResourceType: "registry.childProbeChildren", ResourceId: first.child})
	require.NoError(t, err)
	require.True(t, first.version.Equal(replayed.GetVersion().AsTime()))
	requireNativeRegisteredChild(t, f, first)
	requireNativeChildReadOnlyDenials(t, f, prepared.reader, prepared.readerRoleID, scenes)
	children := iamv1.NewChildRegistrationServiceClient(publicConn)
	requireNativeChildHeldGrant(t, f, children, prepared.reader, prepared.recipient, prepared.registrarRoleID, prepared.effectRoleID, prepared.issuerRoleID, first)
	requireNativeChildTenantCascadeGrant(t, f, children, prepared.reader, prepared.recipient, prepared.tenantAdminRoleID, first)
	if published {
		requireNativeChildPublicationChange(t, f, ctx, iamv1.NewChildRegistrationServiceClient(publicConn), prepared.module, first)
	}
}

type nativeChildRegistrationFixture struct {
	world                                                                        *installationNativeWorld
	module                                                                       iamv1.InternalIAMServiceClient
	scenes                                                                       []nativeRegisteredChild
	reader, recipient                                                            *installruntime.VerifiedOperator
	registrarRoleID, readerRoleID, effectRoleID, tenantAdminRoleID, issuerRoleID string
}

func prepareNativeChildRegistration(t *testing.T, published, grantScenarios bool) nativeChildRegistrationFixture {
	t.Helper()
	delivery := childNativePublicDelivery(t)
	var readerGiven, recipientGiven *ceremonyWorld
	given := &nativeAccessLabelGiven{
		nested: true,
		preparePeople: func(t *testing.T, f *installationNativeWorld) {
			seedNativeAccessLabelAccountFacts(t, f)
			var owner, cluster bool
			require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
				count(*) FILTER (WHERE relation='owner' AND subject='user:'||$2::text)=1,
				count(*) FILTER (WHERE relation='cluster' AND subject='cluster:cluster_root')=1
				FROM ONLY kaname.relation_fact WHERE object_type='account' AND object_id=$1
				AND condition_name='' AND condition_params='{}'::jsonb`, f.tenantID, string(f.given.user)).Scan(&owner, &cluster))
			require.True(t, owner && cluster, "tenant account must have both canonical structural facts before enrollment")
			if grantScenarios {
				readerGiven = childNativePerson(t, f, "CHILD-PUBLIC-READER")
				recipientGiven = childNativePerson(t, f, "CHILD-PUBLIC-RECIPIENT")
			}
		},
	}
	f := newInstallationNativeWorldConfigured(t, 7200, "", true, true,
		nativeWorldOptions{boundedPostgres: true, accessLabelGiven: given})
	plan := installruntime.RegistryRegistrationWriterPlan([]string{f.tenantID})
	input := installruntime.DeliveryInput{RegistrationWriters: plan, Manifests: delivery, CredentialFile: f.creator.CredentialFile}
	startChildNativeFull(t, f, given.authority, input, published)
	// Bearer действительно выдан ceremony после FULL запуска и принят /me.
	f.renewOperator(t, f.given.ctx)
	prepared := nativeChildRegistrationFixture{world: f}
	if grantScenarios {
		prepared.reader = exchangeChildNativePerson(t, f, readerGiven)
		prepared.recipient = exchangeChildNativePerson(t, f, recipientGiven)
		require.NotEqual(t, f.operator.UserID(), prepared.reader.UserID())
		require.NotEqual(t, prepared.reader.UserID(), prepared.recipient.UserID())
		requireNativeAuthority(t, f.given, "user", prepared.reader.UserID(), 0)
		requireNativeAuthority(t, f.given, "user", prepared.recipient.UserID(), 0)
	}
	moduleID := authzguard.ServiceAccountIDForService("registry")
	requireNativeAuthority(t, f.given, "service_account", moduleID, 0)
	var tenantWriter int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT count(*) FROM ONLY kaname.relation_fact
 WHERE (object_type,object_id,relation,subject)=('account',$1,$2,$3)
 AND condition_name='' AND condition_params='{}'::jsonb`,
		f.tenantID, authzguard.RelationWriteRelation, "service_account:"+moduleID).Scan(&tenantWriter))
	require.Equal(t, 1, tenantWriter, "Registry delivery must fold the tenant's installation writer")

	for _, raw := range f.ridList(t, "/iam/v1/roles", "roles", nil) {
		var role iamv1.Role
		require.NoError(t, protojson.Unmarshal(raw, &role))
		if role.Name == "registry.child_public_reader" {
			require.Empty(t, prepared.readerRoleID)
			prepared.readerRoleID = role.Id
		}
		if role.Name == "iam.account.admin" {
			require.Empty(t, prepared.tenantAdminRoleID)
			prepared.tenantAdminRoleID = role.Id
		}
		if role.Name == "registry.child_public_effect" {
			require.Empty(t, prepared.effectRoleID)
			prepared.effectRoleID = role.Id
		}
		if role.Name == "registry.child_public_registrar" {
			require.Empty(t, prepared.registrarRoleID)
			prepared.registrarRoleID = role.Id
		}
	}
	require.NotEmpty(t, prepared.registrarRoleID)
	require.NotEmpty(t, prepared.tenantAdminRoleID)
	scenes := []nativeRegisteredChild{{parent: "public-parent"}}
	if grantScenarios {
		require.NotEmpty(t, prepared.readerRoleID)
		require.NotEmpty(t, prepared.effectRoleID)
		prepared.issuerRoleID = createNativeChildIssuerRole(t, f, prepared.effectRoleID)
		scenes = append(scenes, nativeRegisteredChild{parent: "other-parent"})
	}
	for i := range scenes {
		scene := &scenes[i]
		scene.project = f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/projects", f.operator.Bearer(),
			map[string]any{"accountId": f.tenantID, "name": "project-" + scene.parent}, 0))
		requireNativeChildProjectStructure(t, f, scene.project)
	}
	if grantScenarios {
		require.NotEqual(t, scenes[0].project, scenes[1].project)
	}
	grantNativeRegistryAccountAdmin(t, f, f.tenantID, prepared.tenantAdminRoleID, moduleID)

	moduleConn, err := f.wire.ModuleWriter(filepath.Join(f.session.Root, "pki"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = moduleConn.Close() })
	module := iamv1.NewInternalIAMServiceClient(moduleConn)
	if grantScenarios {
		cluster, err := module.Check(f.given.ctx, &iamv1.CheckRequest{
			SubjectId: "service_account:" + moduleID, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
			Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY,
		})
		require.NoError(t, err)
		require.NotNil(t, cluster)
		require.False(t, cluster.GetAllowed(), "Registry must have no cluster administration authority")
	}
	var targetParents []map[string]any
	var parentIDs []string
	for i := range scenes {
		scene := &scenes[i]
		scene.child = scene.parent + "/candidate"
		scene.parentVersion = time.Now().UTC().Truncate(time.Microsecond)
		_, err = module.RegisterResource(f.given.ctx, &iamv1.RegisterResourceRequest{
			SubjectId: "project:" + scene.project, Relation: "project", Object: "registry_child_probe_container:" + scene.parent,
			ParentProjectId: scene.project, ParentAccountId: f.tenantID,
			ParentChain: []string{"project:" + scene.project, "account:" + f.tenantID}, SourceVersion: timestamppb.New(scene.parentVersion),
		})
		if err != nil {
			capture, cancel := context.WithTimeout(context.WithoutCancel(f.given.ctx), 5*time.Second)
			recordNativePostgresFailure(t, capture, f, "child-parent-registration-postgres.log")
			cancel()
		}
		require.NoError(t, err)
		parentIDs = append(parentIDs, scene.parent)
		targetParents = append(targetParents, map[string]any{"type": "registry.childProbeContainers", "id": scene.parent})
	}

	binding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": f.operator.UserID(), "roleId": prepared.registrarRoleID,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"resources": map[string]any{"resources": targetParents}},
	}, 0))
	// Ждём факт именно этой привязки. Проверка Check для cluster admin
	// может дать доступ и без материализации нового правила.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		ctx, cancel := context.WithTimeout(f.given.ctx, time.Second)
		defer cancel()
		var materialized int
		require.NoError(c, f.given.pool.QueryRow(ctx, `SELECT count(DISTINCT f.object_id)
 FROM kaname.access_binding_emitted_tuples e
 JOIN kaname.relation_fact f ON f.object_type='registry_child_probe_container'
 AND f.object_id=ANY($2::text[]) AND f.relation=e.relation AND f.subject=e.fga_user
 WHERE e.binding_id=$1 AND e.fga_user=$3 AND e.relation='child_registrar'
 AND e.object='registry_child_probe_container:'||f.object_id AND e.source='member'`,
			binding, parentIDs, "user:"+f.operator.UserID()).Scan(&materialized))
		require.Equal(c, len(scenes), materialized, "штатные факты выбранных родителей должны принадлежать этой привязке")
	}, 30*time.Second, 50*time.Millisecond)
	prepared.module = module
	prepared.scenes = scenes
	return prepared
}

func grantNativeRegistryAccountAdmin(t *testing.T, f *installationNativeWorld, accountID, roleID, moduleID string) {
	t.Helper()
	ctx := f.given.ctx
	binding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjects":  []map[string]string{{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": moduleID}},
		"roleId":    roleID,
		"scopeType": "iam.account",
		"scopeId":   accountID,
		"target":    map[string]any{"allInScope": struct{}{}},
	}, 0))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		read, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var held bool
		require.NoError(c, f.given.pool.QueryRow(read, `SELECT EXISTS(
 SELECT FROM ONLY kaname.access_bindings b
 JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id AND (s.resource_type,s.resource_id)=(b.resource_type,b.resource_id)
 JOIN ONLY kaname.access_binding_target_members m ON m.binding_id=b.id AND m.role_id=b.role_id
 JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id=m.binding_id
  AND (e.member_object_type,e.member_object_id)=(m.object_type,m.object_id)
 JOIN ONLY kaname.relation_fact f ON (f.object_type,f.object_id,f.relation,f.subject)=('account',b.resource_id,e.relation,e.fga_user)
 WHERE b.id=$1 AND b.role_id=$2 AND (b.resource_type,b.resource_id)=('account',$3)
  AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.expires_at IS NULL AND b.target='{"allInScope":true}'::jsonb
  AND (s.subject_type,s.subject_id)=('service_account',$4)
  AND (m.object_type,m.object_id,m.verification_status)=('iam.account',$3,'ACTIVE')
  AND e.source='member' AND e.object='account:'||$3 AND e.relation='admin' AND e.fga_user='service_account:'||$4
  AND f.condition_name='' AND f.condition_params='{}'::jsonb)`, binding, roleID, accountID, moduleID).Scan(&held))
		require.True(c, held, "the public account binding must materialize its own Registry admin member and fact")
	}, 30*time.Second, 50*time.Millisecond)
	requireNativeAuthority(t, f.given, "service_account", moduleID, 0)
}

func requireNativeChildProjectStructure(t *testing.T, f *installationNativeWorld, id string) {
	t.Helper()
	project := domain.Project{ID: domain.ProjectID(id), AccountID: domain.AccountID(f.tenantID)}
	expected := project.StructuralFacts()
	var relations, want []string
	for _, fact := range expected {
		relations = append(relations, fact.Relation)
		want = append(want, fact.Relation+"="+fact.User)
	}
	var total int
	var folded []string
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT count(*),
 coalesce(array_agg(relation||'='||subject) FILTER (WHERE condition_name='' AND condition_params='{}'::jsonb),'{}'::text[])
 FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=$1 AND relation=ANY($2::text[])`,
		id, relations).Scan(&total, &folded))
	require.Equal(t, len(expected), total, "public Project.Create must fold exactly its structural pointers")
	require.ElementsMatch(t, want, folded, "project ancestry must be unconditional and match its tenant and cluster")
}

func childNativeAuthorityAction(t *testing.T, f *installationNativeWorld, action string, source ...string) {
	t.Helper()
	env, err := f.stand.Environment(map[string]string{"KANAME_CONFIG_PATH": filepath.Join(f.session.Root, "migrator.yaml")})
	require.NoError(t, err)
	binary := os.Getenv("KANAME_RID_MIGRATOR")
	require.True(t, filepath.IsAbs(binary))
	args := append([]string{"authority-bundle", action}, source...)
	command := startPublicationOwnerCommand(t, f.given.ctx, f.session.Root, "native-"+action, env, binary, args...)
	command.await(t, 90*time.Second)
}

func requireNativeChildPublicationChange(t *testing.T, f *installationNativeWorld, userCtx context.Context,
	children iamv1.ChildRegistrationServiceClient, module iamv1.InternalIAMServiceClient, first nativeRegisteredChild,
) {
	t.Helper()
	ctx := f.given.ctx
	const path = "/iam/v1/catalog/modules/erp:"
	doc := map[string]any{"document": []byte(replicaPublicationDocument)}
	code, raw := f.ridRequest(t, http.MethodPost, path+"planPublication", f.operator.Bearer(), doc)
	require.Equal(t, http.StatusOK, code)
	var plan, applied nativePublicationModel
	require.NoError(t, json.Unmarshal(raw, &plan))
	require.Equal(t, "2", plan.ModelRevision)
	require.NotEmpty(t, plan.ModelDigest)
	require.NotEmpty(t, plan.StateToken)
	doc["stateToken"] = plan.StateToken
	op := f.ridOperation(t, http.MethodPost, path+"applyPublication", f.operator.Bearer(), doc, 0)
	require.NoError(t, json.Unmarshal(f.ridOperatorPrimary(t, op).Response, &applied))
	require.Equal(t, plan.ModelRevision, applied.ModelRevision)
	require.Equal(t, plan.ModelDigest, applied.ModelDigest)

	next := first
	next.child = first.parent + "/after-publication"
	child := &iamv1.RegisterChildRequest{ResourceType: "registry.childProbeChildren", ResourceId: next.child}
	parent := &iamv1.CloseChildParentRequest{ResourceType: "registry.childProbeContainers", ResourceId: first.parent,
		SourceVersion: timestamppb.New(first.parentVersion)}
	// Владелец ещё не активировал редакцию. Ни один участник не может писать на прежней.
	_, err := children.Register(userCtx, child)
	require.Equal(t, codes.Unavailable, status.Code(err))
	_, err = module.CloseChildParent(ctx, parent)
	require.Equal(t, codes.Unavailable, status.Code(err))
	var affected int
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.authority_child_creation WHERE child_type=$1 AND child_id=$2) +
 (SELECT count(*) FROM kaname.authority_child_parent_state WHERE object_type=$3 AND object_id=$4 AND closed_at IS NOT NULL)`,
		child.ResourceType, child.ResourceId, parent.ResourceType, parent.ResourceId).Scan(&affected))
	require.Zero(t, affected)

	activateNativeChildPublication(t, f)
	created, err := children.Register(userCtx, child)
	require.NoError(t, err)
	require.NotNil(t, created.GetVersion())
	require.NoError(t, created.GetVersion().CheckValid())
	next.version = created.GetVersion().AsTime()
	requireNativeRegisteredChild(t, f, next)
	closed, err := module.CloseChildParent(ctx, parent)
	require.NoError(t, err)
	require.NotNil(t, closed.GetClosedAt())
	require.NoError(t, closed.GetClosedAt().CheckValid())
	replay, err := module.CloseChildParent(ctx, parent)
	require.NoError(t, err)
	require.True(t, closed.GetClosedAt().AsTime().Equal(replay.GetClosedAt().AsTime()))
	var persisted time.Time
	var audits int
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT closed_at,
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.resource_registration.parent_closed' AND event_payload#>>'{object,id}'=$2)
 FROM kaname.authority_child_parent_state WHERE object_type=$1 AND object_id=$2`, parent.ResourceType, parent.ResourceId).Scan(&persisted, &audits))
	require.True(t, persisted.Equal(closed.GetClosedAt().AsTime()))
	require.Equal(t, 1, audits)
}

func activateNativeChildPublication(t *testing.T, f *installationNativeWorld) {
	t.Helper()
	ctx := f.given.ctx
	childNativeAuthorityAction(t, f, "stage-full", "--publication")
	childNativeAuthorityAction(t, f, "activate-full", "--publication")
	childNativeAuthorityAction(t, f, "verify-full", "--publication")
	// Сходимость проверяем чтением, чтобы успешную запись исполнить ровно раз.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var catalog nativePublicationCatalog
		code, err := f.wire.JSON(attempt, http.MethodGet, "/iam/v1/permissionCatalog", f.operator.Bearer(), nil, &catalog)
		require.NoError(c, err)
		require.Equal(c, http.StatusOK, code)
		require.ElementsMatch(c, []string{"get", "sign"}, catalog.erpContract())
	}, 30*time.Second, 100*time.Millisecond)
}

// 02/04 проверяют право чтения конкретного родителя через публичную авторизацию.
// У синтетического модуля нет предметного Get; ответ Check не выдаётся за чтение.
func requireNativeChildReadOnlyDenials(t *testing.T, f *installationNativeWorld, reader *installruntime.VerifiedOperator, role string, scenes []nativeRegisteredChild) {
	t.Helper()
	parent := scenes[0].parent
	check := func(c require.TestingT, relation string) bool {
		var raw json.RawMessage
		ctx, cancel := context.WithTimeout(f.given.ctx, time.Second)
		defer cancel()
		code, err := f.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", reader.Bearer(), map[string]any{
			"subject":  "user:" + reader.UserID(),
			"resource": map[string]any{"type": "registry_child_probe_container", "id": parent},
			"action":   "registry.childProbeContainers.get", "requiredRelation": relation,
		}, &raw)
		require.NoError(c, err)
		require.Equal(c, http.StatusOK, code)
		var response iamv1.AuthorizeCheckResponse
		require.NoError(c, protojson.Unmarshal(raw, &response))
		return response.Allowed
	}
	require.False(t, check(t, ""), "до привязки у отдельного человека нет права чтения этого родителя")
	binding := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/accessBindings", f.operator.Bearer(), map[string]any{
		"subjectType": "user", "subjectId": reader.UserID(), "roleId": role,
		"scopeType": "iam.account", "scopeId": f.tenantID,
		"target": map[string]any{"resources": map[string]any{"resources": []map[string]any{
			{"type": "registry.childProbeContainers", "id": parent},
		}}},
	}, 0))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var emitted bool
		// Обычный v_get остаётся в журнале выдачи. Native Check разрешает
		// его через живой источник права без прямой строки relation_fact.
		require.NoError(c, f.given.pool.QueryRow(f.given.ctx, `SELECT EXISTS (
 SELECT 1 FROM kaname.access_binding_emitted_tuples
 WHERE binding_id=$1 AND fga_user=$3 AND relation='v_get'
 AND object='registry_child_probe_container:'||$2 AND source='member')`,
			binding, parent, "user:"+reader.UserID()).Scan(&emitted))
		require.True(c, emitted, "выдача v_get относится именно к созданной публичной привязке")
		require.True(c, check(c, ""), "настоящий bearer получает get именно родителя")
	}, 30*time.Second, 50*time.Millisecond)
	require.False(t, check(t, "child_registrar"), "read-only не даёт отдельного глагола создания")
	requireNativeAuthority(t, f.given, "user", reader.UserID(), 0)

	candidates := []string{scenes[0].child, parent + "/reader-denied", "missing-parent/reader-denied"}
	var missing int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT count(*) FROM kaname.resource_mirror
 WHERE object_type='registry.childProbeContainers' AND object_id='missing-parent'`).Scan(&missing))
	require.Zero(t, missing)
	// Не сравниваем изменяемые статусы фоновых очередей. Неизменяемые receipts
	// фиксируют весь расход успешных созданий, включая оба законных близнеца.
	receipts := func() string {
		var raw []byte
		require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY child_id,source_version),'[]')
 FROM kaname.authority_child_creation c WHERE child_type='registry.childProbeChildren'`).Scan(&raw))
		return string(raw)
	}
	before := receipts()
	for _, child := range candidates {
		factsBefore := readNativeChildFacts(t, f, scenes)
		var response json.RawMessage
		code, err := f.wire.JSON(f.given.ctx, http.MethodPost, "/iam/v1/childRegistrations:register", reader.Bearer(),
			map[string]any{"resourceType": "registry.childProbeChildren", "resourceId": child}, &response)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, code)
		require.JSONEq(t, `{"code":7,"message":"permission denied","details":[]}`, string(response))
		if child != scenes[0].child {
			var effects int
			require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
 (SELECT count(*) FROM kaname.resource_mirror WHERE object_type='registry.childProbeChildren' AND object_id=$1)+
 (SELECT count(*) FROM kaname.resource_parent_edge WHERE object_type='registry_child_probe_child' AND object_id=$1)+
 (SELECT count(*) FROM kaname.resource_registration_scope WHERE object_type='registry_child_probe_child' AND object_id=$1)+
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type='registry_child_probe_child' AND object_id=$1)+
 (SELECT count(*) FROM kaname.authority_child_creation WHERE child_type='registry.childProbeChildren' AND child_id=$1)+
 (SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='registry_child_probe_child:'||$1)+
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='registry.childProbeChildren' AND object_id=$1)+
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_payload#>>'{object,id}'=$1)`, child).Scan(&effects))
			require.Zero(t, effects, "отказ не создаёт регистрацию, версию, отношения или успешные эффекты")
		}
		require.JSONEq(t, before, receipts(), "отказ не расходует успешные создания")
		requireNativeChildFactsAfterDenial(t, f, scenes, factsBefore)
	}
	var denials int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type='iam.child_registration.refused' AND event_payload=$1::jsonb`,
		`{"actor":"user:`+reader.UserID()+`","outcome":"permission_denied","reason":"permission_denied"}`).Scan(&denials))
	require.Equal(t, len(candidates), denials, "все запросы отвергнуты проверкой права без раскрытия координат")
}

type nativeRegisteredChild struct {
	parent, project, child string
	version, parentVersion time.Time
}

type nativeChildFacts struct {
	parent, ownerViewer string
}

func readNativeChildFacts(t *testing.T, f *installationNativeWorld, scenes []nativeRegisteredChild) []nativeChildFacts {
	t.Helper()
	facts := make([]nativeChildFacts, len(scenes))
	for i, scene := range scenes {
		facts[i] = readNativeChildFactState(t, f, scene)
	}
	return facts
}

func requireNativeChildFactsAfterDenial(t *testing.T, f *installationNativeWorld, scenes []nativeRegisteredChild, before []nativeChildFacts) {
	t.Helper()
	for i, scene := range scenes {
		after := requireNativeRegisteredChild(t, f, scene)
		require.True(t, before[i].parent == after.parent, "denial changed a child registration fact")
		// The worker can first project the pre-existing owner binding between reads.
		if before[i].ownerViewer != "" {
			require.True(t, before[i].ownerViewer == after.ownerViewer, "denial changed an existing child owner projection")
		}
	}
}

func readNativeChildFactState(t *testing.T, f *installationNativeWorld, scene nativeRegisteredChild) nativeChildFacts {
	t.Helper()
	// Every fact must be the registration pointer or have the exact operator's
	// tenant-owner provenance for viewer, the tier for this get-only type.
	// Observe the fact and its proof in one statement.
	var facts nativeChildFacts
	var parents, unexpected, viewers, operators, ownerEmissions int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `WITH facts AS (
 SELECT encode(sha256(convert_to(to_jsonb(f)::text,'UTF8')),'hex') AS image,
  f.relation='parent' AND f.subject=$2 AND f.source_version=$3 AS parent,
  f.relation='viewer' AS viewer,
  f.subject='user:'||$4 AS operator_subject,
  f.condition_name='' AND f.condition_params='{}'::jsonb AS unconditional,
  isfinite(f.source_version) AND f.source_version<>$3 AS separate_version,
  (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples e
   WHERE (e.object,e.relation,e.fga_user)=(f.object_type||':'||f.object_id,f.relation,f.subject)) AS emissions,
  (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples e
   JOIN ONLY kaname.access_binding_target_members m ON (m.binding_id,m.object_type,m.object_id)=
     (e.binding_id,e.member_object_type,e.member_object_id)
   JOIN ONLY kaname.access_bindings b ON (b.id,b.role_id)=(m.binding_id,m.role_id)
   JOIN ONLY kaname.access_binding_subjects s ON (s.binding_id,s.resource_type,s.resource_id)=
     (b.id,b.resource_type,b.resource_id)
   JOIN ONLY kaname.accounts a ON a.id=b.resource_id AND a.owner_user_id=s.subject_id
   JOIN ONLY kaname.roles r ON r.id=b.role_id
   WHERE (e.object,e.relation,e.fga_user)=(f.object_type||':'||f.object_id,f.relation,f.subject)
     AND e.source='member' AND (m.object_type,m.object_id)=('registry.childProbeChildren',f.object_id)
     AND m.verification_status='ACTIVE' AND m.live
     AND (b.resource_type,b.resource_id,b.scope)=('account',$5,$6)
     AND (b.subject_type,b.subject_id)=(s.subject_type,s.subject_id) AND (s.subject_type,s.subject_id)=('user',$4)
     AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.narrowed_at IS NULL AND b.expires_at IS NULL
     AND b.target='{"allInScope":true}'::jsonb AND b.deletion_protection AND b.created_at<$3
     AND r.id=$7 AND r.name='owner' AND r.is_system AND r.live AND r.owner_module IS NULL) AS owner_emissions
 FROM ONLY kaname.relation_fact f
 WHERE (f.object_type,f.object_id)=('registry_child_probe_child',$1)
), classified AS (
 SELECT *, parent AND unconditional AS canonical_parent,
  viewer AND operator_subject AND unconditional AND separate_version AND emissions=1 AND owner_emissions=1 AS owner_viewer
 FROM facts
)
SELECT count(*) FILTER (WHERE canonical_parent), count(*) FILTER (WHERE NOT (canonical_parent OR owner_viewer)),
 coalesce(max(image) FILTER (WHERE canonical_parent),''), coalesce(max(image) FILTER (WHERE owner_viewer),''),
 count(*) FILTER (WHERE viewer), count(*) FILTER (WHERE operator_subject), count(*) FILTER (WHERE owner_emissions=1)
FROM classified`, scene.child, "registry_child_probe_container:"+scene.parent, scene.version,
		f.operator.UserID(), f.tenantID, domain.ScopeAccount, domain.OwnerRoleID).
		Scan(&parents, &unexpected, &facts.parent, &facts.ownerViewer, &viewers, &operators, &ownerEmissions))
	require.Equal(t, 1, parents, "one unconditional canonical parent at the Child registration version")
	require.Zero(t, unexpected, "unexpected child relations (viewer=%d, operator=%d, owner-proven=%d)", viewers, operators, ownerEmissions)
	return facts
}

func requireNativeRegisteredChild(t *testing.T, f *installationNativeWorld, scene nativeRegisteredChild) nativeChildFacts {
	t.Helper()
	childID, parentID, project := scene.child, scene.parent, scene.project
	var version time.Time
	var account, actualProject, actor string
	var chain []string
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT source_version,parent_account_id,parent_project_id,
 (SELECT array_agg(parent_type||':'||parent_id ORDER BY depth) FROM kaname.resource_parent_edge
 WHERE object_type='registry_child_probe_child' AND object_id=$1)
 FROM kaname.resource_mirror WHERE object_type='registry.childProbeChildren' AND object_id=$1`, childID).
		Scan(&version, &account, &actualProject, &chain))
	require.True(t, version.Equal(scene.version))
	require.Equal(t, f.tenantID, account)
	require.Equal(t, project, actualProject)
	require.Equal(t, []string{"registry_child_probe_container:" + parentID, "project:" + project, "account:" + f.tenantID}, chain)
	var scopes, expectedScopes, receipts, audits int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
 (SELECT count(*) FROM kaname.resource_registration_scope WHERE object_type='registry_child_probe_child' AND object_id=$1),
 (SELECT count(*) FROM kaname.resource_registration_scope WHERE object_type='registry_child_probe_child' AND object_id=$1 AND account_id=$2 AND project_id=$3),
 (SELECT count(*) FROM kaname.authority_child_creation WHERE child_type='registry.childProbeChildren' AND child_id=$1 AND user_id=$5 AND source_version=$4),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_payload#>>'{object,id}'=$1),
 (SELECT event_payload->>'actor' FROM kaname.audit_outbox WHERE event_payload#>>'{object,id}'=$1 LIMIT 1)`,
		childID, f.tenantID, project, version, f.operator.UserID()).
		Scan(&scopes, &expectedScopes, &receipts, &audits, &actor))
	require.Equal(t, 1, scopes)
	require.Equal(t, 1, expectedScopes)
	require.Equal(t, 1, receipts)
	require.Equal(t, 1, audits)
	require.Equal(t, "user:"+f.operator.UserID(), actor)
	return readNativeChildFactState(t, f, scene)
}

// Начальный запуск доставляет каталог. Отдельный операторский переход
// активирует его на той же базе до запуска службы под ограниченным LOGIN.
func startChildNativeFull(t *testing.T, f *installationNativeWorld, authority nativeAccessLabelAuthority, input installruntime.DeliveryInput, published bool) {
	t.Helper()
	// Базовая выдача C уже использовала удержанное решение Gen1. Владелец
	// подготавливает именно тот каталог, с которым запустится FULL.
	dir := authority.prepareGen1Delivery(t, f, input.Manifests)
	if published {
		authority.stageModuleSeed(t, f, "--gen1", "--manifest-dir", dir)
		installChildNativeGen1Roles(t, f, authority, input, dir)
		childNativeAuthorityAction(t, f, "bootstrap-publication", "--manifest-dir", dir)
		authority.stagePublishedModuleSeed(t, f, "--manifest-dir", dir)
	} else {
		// Delivery activated the Gen1 bundle. Close it through the owner command
		// before staging the same delivered model under the FULL contract.
		childNativeAuthorityAction(t, f, "close")
		for _, action := range []string{"stage-full", "activate-full", "verify-full"} {
			childNativeAuthorityAction(t, f, action, "--manifest-dir", dir)
		}
		authority.stageModuleSeed(t, f, "--full", "--manifest-dir", dir)
	}

	const appName = "child-native-full"
	f.session.Environment = nativeAccessLabelEnvironment(
		authority.gen1Environment(f.session.Environment, appName),
		map[string]string{"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS": "true"},
	)
	process := f.applyDelivery(t, input, dir)
	rid09AwaitBaseRoleProjections(t, f.given.ctx, process)
	// Start the Child scenarios after the startup pass stops changing policy epochs.
	awaitNativeAccessLabelBackfill(t, f.given.ctx, []*nativeAccessLabelReplica{{name: appName, process: process}})
	authority.requireProcessLogins(t, f, appName)
}

func installChildNativeGen1Roles(t *testing.T, f *installationNativeWorld, authority nativeAccessLabelAuthority, input installruntime.DeliveryInput, manifestDir string) {
	t.Helper()
	// Publication activates the catalog. Install its delivered roles through Gen1 serve first.
	const appName = "child-native-published-gen1-delivery"
	previous := f.session.Environment
	f.session.Environment = authority.gen1Environment(previous, appName)
	defer func() { f.session.Environment = previous }()

	ctx := f.given.ctx
	process, err := f.session.StartMountedCatalogOnly(ctx, input.Manifests, input.RegistrationWriters, manifestDir)
	require.NoError(t, err)
	require.NoError(t, process.OwnsListeners(installruntime.DefaultNativePorts().All()...))
	ridAwaitRoleProjectionsAt(t, ctx, process, appName)
	authority.requireProcessLogins(t, f, appName)
	f.renewOperator(t, ctx)
	f.requireRegistrationWriterPlan(t, input.RegistrationWriters)

	want := []string{"registry.child_public_effect", "registry.child_public_reader", "registry.child_public_registrar"}
	var delivered []string
	for _, raw := range f.ridList(t, "/iam/v1/roles", "roles", nil) {
		var role iamv1.Role
		require.NoError(t, protojson.Unmarshal(raw, &role))
		if slices.Contains(want, role.GetName()) {
			require.NotEmpty(t, role.GetId())
			delivered = append(delivered, role.GetName())
		}
	}
	require.ElementsMatch(t, want, delivered, "Gen1 must install all Child roles before publication")

	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	require.NoError(t, f.session.Stop(stop))
}

// Сохраняем существующий независимый registry fixture и добавляем только
// пробные типы/роль. Реальная служба svc-registry этому миру не требуется.
func childNativePublicDelivery(t *testing.T) installruntime.RIDDeliveryFixture {
	t.Helper()
	delivery := ridLifecycleDelivery(t, false)
	var doc, extra map[string]any
	require.NoError(t, yaml.Unmarshal(delivery.First, &doc))
	// The native enrollment installs the module identity and scoped writer.
	// Child uses its own roles and does not use the RID issuer or delegation.
	delete(doc, "seed")
	require.NoError(t, yaml.Unmarshal([]byte(`resources:
  - name: childProbeContainers
    objectType: registry_child_probe_container
    parents: [project]
    producer: authored
    verbs: [get]
    relations:
      - {name: child_registrar, definition: "[user]"}
      - {name: child_probe_supervisor, definition: "[user]"}
  - name: childProbeChildren
    objectType: registry_child_probe_child
    parents:
      - {name: parent, type: registry_child_probe_container}
    cascade: [{relation: child_probe_supervisor, from: parent}]
    producer: authored
    verbs: [get]
    containerVerbs:
      - {name: registerChild, parent: parent, relation: child_registrar}
    childRegistration:
      verb: registerChild
      parentSegments: 1
      maxChildren: 4
      maxCreates: 4
      windowSeconds: 60
  - name: childProbeTenantChildren
    objectType: registry_child_probe_tenant_child
    parents:
      - {name: parent, type: registry_child_probe_container}
    producer: authored
    verbs: [get]
    containerVerbs:
      - {name: registerChild, parent: parent, relation: child_registrar}
    childRegistration:
      verb: registerChild
      parentSegments: 1
      maxChildren: 4
      maxCreates: 4
      windowSeconds: 60
roles:
  - id: registry.child_public_effect
    description: Read child resources after their exact registration
    tier: {tierType: iam.cluster, tierId: cluster_root}
    rules:
      - module: registry
        resources: [childProbeChildren, childProbeTenantChildren]
        classes: [get]
  - id: registry.child_public_reader
    description: Read-only parent permission without child registration
    tier: {tierType: iam.cluster, tierId: cluster_root}
    rules:
      - module: registry
        resources: [childProbeContainers]
        classes: [get]
  - id: registry.child_public_registrar
    description: Independent public child registration probe
    tier: {tierType: iam.cluster, tierId: cluster_root}
    rules:
      - module: registry
        resources: [childProbeContainers]
        classes: [get]
        children:
          - resources: [childProbeChildren, childProbeTenantChildren]
            classes: [registerChild]
`), &extra))
	for _, key := range []string{"resources", "roles"} {
		base, ok := doc[key].([]any)
		require.True(t, ok)
		added, ok := extra[key].([]any)
		require.True(t, ok)
		doc[key] = append(base, added...)
	}
	var err error
	delivery.First, err = yaml.Marshal(doc)
	require.NoError(t, err)
	_, err = manifest.Load(delivery.First)
	require.NoError(t, err)
	return delivery
}

func nativePublicGRPC(t *testing.T, pki string, port int) *grpc.ClientConn {
	t.Helper()
	ca, err := os.ReadFile(filepath.Join(pki, "ca.crt"))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca))
	leaf, err := tls.LoadX509KeyPair(filepath.Join(pki, "srv.crt"), filepath.Join(pki, "srv.key"))
	require.NoError(t, err)
	conn, err := grpc.NewClient("localhost:"+strconv.Itoa(port), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{leaf}, ServerName: "localhost", MinVersion: tls.VersionTLS12,
	})))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
