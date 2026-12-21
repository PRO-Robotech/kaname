// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
)

const nestedReaderRole = "registry.team_reader"

func TestAccessLabelsNestedTwoNativeReplicas(t *testing.T) {
	testAccessLabelsNestedTwoNativeReplicas(t, 1)
}

func TestAccessLabelsNestedTwoNativeReplicasLarge(t *testing.T) {
	testAccessLabelsNestedTwoNativeReplicas(t, domain.MaxSubjectsPerBinding)
}

type nestedReplicaScene struct {
	f                             *installationNativeWorld
	writer, reader                *nativeAccessLabelReplica
	account, registry, repository string
	neighbor, foreign             nestedRegistryPair
	subjects, controls            []string
	readerBearer, binding         string
	controlBinding                string
	migrationRows                 []byte
	migrationHead                 int64
}

type nestedRegistryPair struct {
	registry, repository string
}

func (s *nestedReplicaScene) metadataPath() string {
	return nestedMetadataPath("registry.registries", s.registry)
}

func nestedMetadataPath(resourceType, id string) string {
	return "/iam/v1/resourceMetadata/" + resourceType + "?resourceId=" + url.QueryEscape(id)
}

func (s *nestedReplicaScene) processes(t *testing.T) {
	t.Helper()
	s.writer.assertContinuing(t)
	s.reader.assertContinuing(t)
	require.NotEqual(t, s.writer.pid, s.reader.pid)
}

func testAccessLabelsNestedTwoNativeReplicas(t *testing.T, subjectCount int) {
	t.Helper()
	scene, roles := startNestedReplicaScene(t, subjectCount, "nested-native", true, nestedManifestReaderRole(nestedReaderRole, "before"))
	scene.binding = scene.grant(t, roles[nestedReaderRole], scene.subjects)
	scene.controlBinding = scene.grant(t, roles["registry.reader"], scene.controls)
	require.NotEqual(t, scene.binding, scene.controlBinding)
	result := scene.run(t)
	scene.writeObservation(t, "access-label-nested-observations.json", map[string]any{
		"scenario": "access-label-nested-two-replicas", "schema_version": 3, "subjects": subjectCount, "controls": len(scene.controls),
		"binding": scene.binding, "control_binding": scene.controlBinding, "sequence": result,
	})
}

func nestedManifestReaderRole(id, value string) map[string]any {
	return map[string]any{
		"id": id, "description": "Чтение реестра и его репозиториев по защищённой метке реестра",
		"tier": map[string]string{"tierType": "iam.cluster", "tierId": "cluster_root"},
		"rules": []any{map[string]any{
			"module": "registry", "resources": []string{"registries"}, "classes": []string{"get", "list"},
			"matchAccessLabels": map[string]string{"team": value},
			"children":          []any{map[string]any{"resources": []string{"repositories"}, "classes": []string{"get", "list"}}},
		}},
	}
}

type nestedReplicaOptions struct {
	measureRevoke bool
	scopeControls bool
	definitions   []kanamepg.AccessLabelDeclaration
}

func startNestedReplicaScene(t *testing.T, subjectCount int, resourcePrefix string, measureRevoke bool, extraRoles ...map[string]any) (*nestedReplicaScene, map[string]string) {
	t.Helper()
	return startNestedReplicaSceneWithOptions(t, subjectCount, resourcePrefix, nestedReplicaOptions{measureRevoke: measureRevoke}, extraRoles...)
}

func startNestedReplicaSceneWithOptions(t *testing.T, subjectCount int, resourcePrefix string, options nestedReplicaOptions, extraRoles ...map[string]any) (*nestedReplicaScene, map[string]string) {
	t.Helper()
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires the leased native access-label acceptance job and frozen KANAME_RID_* artifacts")
	}
	delivery := ridLifecycleDelivery(t, false)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(delivery.First, &doc))
	// This fixture uses the Registry model and an explicit account writer
	// plan. The delegation lifecycle belongs to the separate installation tests.
	delete(doc, "seed")
	roles, ok := doc["roles"].([]any)
	require.True(t, ok)
	roleIDs := map[string]string{"registry.reader": "", "iam.account.admin": ""}
	for _, role := range extraRoles {
		id, ok := role["id"].(string)
		require.True(t, ok)
		roleIDs[id] = ""
		roles = append(roles, role)
	}
	doc["roles"] = roles
	var err error
	delivery.First, err = yaml.Marshal(doc)
	require.NoError(t, err)
	_, err = manifest.Load(delivery.First)
	require.NoError(t, err)

	given := &nativeAccessLabelGiven{subjectCount: subjectCount, nested: true}
	f := newInstallationNativeWorldConfigured(t, 7200, "", true, false, nativeWorldOptions{boundedPostgres: true, accessLabelGiven: given})
	ctx := f.given.ctx
	before, headBefore := nativeAccessLabelMigrationRows(t, f)
	// Настоящее создание аккаунта пишет также его структурные факты и выдачу владельца.
	account := f.ridOperatorID(t, nativeAccessLabelOperation(t, f, f.wire, f.wire, http.MethodPost, "/iam/v1/accounts",
		map[string]string{"name": "nested-access-labels"}, codes.OK))
	// Membership.Create also captures the operator's original account and active membership.
	var oldOwner, oldCluster, oldMembership bool
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE (object_type,object_id,relation,subject)=('account',$1,'owner','user:'||$2::text)
        AND condition_name='' AND condition_params='{}'::jsonb),
 EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE (object_type,object_id,relation,subject)=('account',$1,'cluster','cluster:'||$3::text)
        AND condition_name='' AND condition_params='{}'::jsonb),
 EXISTS(SELECT FROM ONLY kaname.memberships WHERE (account_id,user_id,state)=($1,$2,'ACTIVE'))`,
		f.tenantID, f.operator.UserID(), domain.ClusterSingletonID).Scan(&oldOwner, &oldCluster, &oldMembership))
	require.True(t, oldOwner, "original account owner fact must be folded before Membership.Create")
	require.True(t, oldCluster, "original account cluster fact must be folded before Membership.Create")
	require.True(t, oldMembership, "original account membership must already be active")
	// Первичная выдача Apply требует действующего членства владельца в этом аккаунте.
	membershipOp := f.ridOperation(t, http.MethodPost, "/iam/v1/memberships", f.operator.Bearer(), map[string]string{
		"accountId": account, "email": f.given.email,
	}, 0)
	var response anypb.Any
	var membership iamv1.Membership
	require.NoError(t, protojson.Unmarshal(f.ridOperatorPrimary(t, membershipOp).Response, &response))
	require.NoError(t, response.UnmarshalTo(&membership))
	require.Equal(t, account, membership.GetAccountId())
	require.Equal(t, f.operator.UserID(), membership.GetUserId())
	require.Equal(t, iamv1.Membership_ACTIVE, membership.GetState())

	writerAccounts := []string{account}
	if options.scopeControls {
		writerAccounts = append(writerAccounts, f.tenantID)
	}
	f.writerPlan = installruntime.RegistryRegistrationWriterPlan(writerAccounts)
	process := given.authority.applyNestedFullDelivery(t, f, delivery)
	const fullInstall = "nested-access-labels-full-install"
	ridAwaitRoleProjectionsAt(t, ctx, process, fullInstall)
	// Wait for the startup binding pass before the fixture writes that use issuer snapshots.
	awaitNativeAccessLabelBackfill(t, ctx, []*nativeAccessLabelReplica{{name: fullInstall, process: process}})
	f.renewOperator(t, ctx)
	scene := &nestedReplicaScene{
		f: f, account: account, registry: resourcePrefix + "-registry", repository: resourcePrefix + "-repository",
		migrationRows: before, migrationHead: headBefore,
	}
	project := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/projects", f.operator.Bearer(), map[string]string{"accountId": account, "name": "nested-access-labels"}, 0))
	for _, raw := range f.ridList(t, "/iam/v1/roles", "roles", nil) {
		var role struct{ ID, Name string }
		require.NoError(t, json.Unmarshal(raw, &role))
		if _, wanted := roleIDs[role.Name]; wanted {
			require.Empty(t, roleIDs[role.Name])
			roleIDs[role.Name] = role.ID
		}
	}
	for name, id := range roleIDs {
		require.NotEmpty(t, id, "роль %s должна быть опубликована", name)
	}
	// First registrations also need Grant on the account that holds the installation writer.
	moduleID := authzguard.ServiceAccountIDForService("registry")
	grantNativeRegistryAccountAdmin(t, f, account, roleIDs["iam.account.admin"], moduleID)
	scene.register(t, scene.account, project, nestedRegistryPair{scene.registry, scene.repository})
	if options.scopeControls {
		scene.neighbor = nestedRegistryPair{resourcePrefix + "-neighbor-registry", resourcePrefix + "-neighbor-repository"}
		scene.foreign = nestedRegistryPair{resourcePrefix + "-foreign-registry", resourcePrefix + "-foreign-repository"}
		scene.register(t, scene.account, project, scene.neighbor)
		grantNativeRegistryAccountAdmin(t, f, f.tenantID, roleIDs["iam.account.admin"], moduleID)
		foreignProject := f.ridOperatorID(t, f.ridOperation(t, http.MethodPost, "/iam/v1/projects", f.operator.Bearer(), map[string]string{"accountId": f.tenantID, "name": "nested-access-labels-foreign"}, 0))
		scene.register(t, f.tenantID, foreignProject, scene.foreign)
	}
	scene.readerBearer = given.readerBearer(t, f)
	scene.subjects = given.subjects
	scene.controls = given.controls
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = f.session.Stop(stop)
	cancel()
	require.NoError(t, err)
	scene.publish(t, given.authority, process, delivery.First, options.definitions)
	if options.measureRevoke {
		enableNativeAccessLabelPreflightTracking(t, ctx, f.given.pool)
	}
	authority := given.authority
	scene.writer = startNativeAccessLabelReplicaWithLogging(t, f, "writer-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor, options.measureRevoke)
	scene.reader = startNativeAccessLabelReplica(t, f, "reader-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor)
	replicas := []*nativeAccessLabelReplica{scene.writer, scene.reader}
	for _, r := range replicas {
		authority.requireProcessLogins(t, f, r.name)
		ridAwaitRoleProjectionsAt(t, ctx, r.process, "nested-access-labels-"+r.name)
	}
	awaitNativeAccessLabelBackfill(t, ctx, replicas)
	scene.processes(t)
	f.renewOperator(t, ctx)
	scene.mutate(t, http.MethodPatch, scene.metadataPath(), map[string]any{"updateMask": "labels,accessLabels", "labels": map[string]string{"team": "before"}, "accessLabels": map[string]string{"team": "before"}})
	scene.assertMetadata(t, "before")
	return scene, roleIDs
}

func (s *nestedReplicaScene) grant(t *testing.T, role string, ids []string) string {
	t.Helper()
	var subjects []map[string]string
	for _, id := range ids {
		subjects = append(subjects, map[string]string{"type": "SUBJECT_TYPE_USER", "id": id})
	}
	op := s.mutate(t, http.MethodPost, "/iam/v1/accessBindings", map[string]any{
		"scopeType": "iam.account", "scopeId": s.account, "roleId": role, "subjects": subjects,
		"target": map[string]any{"resources": map[string]any{"resources": []map[string]string{{"type": "registry.registries", "id": s.registry}}}},
	})
	var metadata struct {
		ID string `json:"accessBindingId"`
	}
	require.NoError(t, json.Unmarshal(s.f.ridOperatorPrimary(t, op).Metadata, &metadata))
	require.NotEmpty(t, metadata.ID)
	return metadata.ID
}

func (s *nestedReplicaScene) writeObservation(t *testing.T, filename string, fields map[string]any) {
	t.Helper()
	after, headAfter := nativeAccessLabelMigrationRows(t, s.f)
	require.Equal(t, s.migrationRows, after)
	require.Equal(t, s.migrationHead, headAfter)
	fields["registry"], fields["repository"] = s.registry, s.repository
	fields["writer"], fields["reader"] = s.writer.observation(t), s.reader.observation(t)
	fields["migration_head"] = headAfter
	fields["binary_sha256"] = s.f.session.BinarySHA256
	fields["migrator_sha256"] = nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR"))
	raw, err := json.MarshalIndent(fields, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(s.f.session.Root, filename), append(raw, '\n'), 0600))
}

func (s *nestedReplicaScene) register(t *testing.T, account, project string, pair nestedRegistryPair) {
	t.Helper()
	conn, err := s.f.wire.ModuleWriter(filepath.Join(s.f.session.Root, "pki"))
	require.NoError(t, err)
	defer conn.Close()
	client := iamv1.NewInternalIAMServiceClient(conn)
	baseChain := []string{"project:" + project, "account:" + account}
	for _, entry := range []struct {
		kind, object, relation, parent string
		chain                          []string
	}{
		{"registry", "registry_registry:" + pair.registry, "project", "project:" + project, baseChain},
		{"repository", "registry_repository:" + pair.repository, "parent", "registry_registry:" + pair.registry, append([]string{"registry_registry:" + pair.registry}, baseChain...)},
	} {
		for _, fact := range []struct{ relation, subject string }{{entry.relation, entry.parent}, {"owner", "user:" + s.f.operator.UserID()}} {
			_, err := client.RegisterResource(s.f.given.ctx, &iamv1.RegisterResourceRequest{SubjectId: fact.subject, Relation: fact.relation, Object: entry.object, ParentProjectId: project, ParentAccountId: account, ParentChain: entry.chain, SourceVersion: timestamppb.Now()})
			if err != nil {
				capture, cancel := context.WithTimeout(context.WithoutCancel(s.f.given.ctx), 5*time.Second)
				recordNativePostgresFailure(t, capture, s.f, "nested-registry-registration-postgres.log")
				cancel()
				t.Fatalf("nested Registry registration step=%s-%s grpc_code=%s", entry.kind, fact.relation, status.Code(err))
			}
			response, err := client.Check(s.f.given.ctx, &iamv1.CheckRequest{SubjectId: fact.subject, Relation: fact.relation, Object: entry.object, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
			require.NoError(t, err)
			require.True(t, response.Allowed)
		}
	}
}

func (s *nestedReplicaScene) publish(t *testing.T, authority nativeAccessLabelAuthority, installed *installruntime.Process, document []byte, extraDefinitions []kanamepg.AccessLabelDeclaration) {
	t.Helper()
	f := s.f
	ctx := f.given.ctx
	processConfig := filepath.Join(filepath.Dir(filepath.Dir(installed.StdoutPath)), "config.yaml")
	require.Equal(t, installed.ConfigSHA256, nativeAccessLabelDigest(t, processConfig))
	var profile struct{ Manifests struct{ Dir string } }
	raw, err := os.ReadFile(processConfig)
	require.NoError(t, err)
	require.NoError(t, yaml.Unmarshal(raw, &profile))
	dir := profile.Manifests.Dir
	require.True(t, filepath.IsAbs(dir))
	delivery, err := manifest.LoadDeliveredDocuments(dir)
	require.NoError(t, err)
	require.Len(t, delivery, 1)
	require.Equal(t, document, delivery[0].Bytes)
	definitions := []kanamepg.AccessLabelDeclaration{{Module: "registry", Resource: "registries", Key: "team", Values: []string{"before", "after"}}}
	definitions = append(definitions, extraDefinitions...)
	if s.foreign != (nestedRegistryPair{}) {
		for _, declaration := range definitions {
			declaration.Account = f.tenantID
			definitions = append(definitions, declaration)
		}
	}
	for index, declaration := range definitions {
		if declaration.Account == "" {
			declaration.Account = s.account
		}
		// Декларация создаётся тем же owner API, что и команда add-access-label.
		definition, err := kanamepg.New(f.given.pool, nil).AddAccessLabelValues(ctx, declaration)
		require.NoError(t, err)
		name := "nested-issue-initial-access-label-apply"
		if index != 0 {
			name += "-" + strconv.Itoa(index)
		}
		nestedAuthorityNamedAction(t, f, name, "issue-initial-access-label-apply", "--manifest-dir", dir,
			"--account", declaration.Account, "--definition", definition.ID, "--expected-revision", strconv.FormatInt(definition.Revision, 10))
	}
	nestedAuthorityAction(t, f, "bootstrap-publication", "--manifest-dir", dir)
	authority.stagePublishedModuleSeed(t, f, "--image-only")
}

func nestedAuthorityAction(t *testing.T, f *installationNativeWorld, action string, args ...string) {
	t.Helper()
	nestedAuthorityNamedAction(t, f, "nested-"+action, action, args...)
}

func nestedAuthorityNamedAction(t *testing.T, f *installationNativeWorld, name, action string, args ...string) {
	t.Helper()
	config := filepath.Join(f.session.Root, "migrator.yaml")
	environment := publicationNativeEnvironment(f.session.Environment, map[string]string{"KANAME_CONFIG_PATH": config})
	binary := os.Getenv("KANAME_RID_MIGRATOR")
	_ = publicationNativeDigest(t, binary)
	command := startPublicationOwnerCommand(t, f.given.ctx, f.session.Root, name, environment, binary,
		append([]string{"authority-bundle", action}, args...)...)
	command.await(t, 90*time.Second)
}

func (s *nestedReplicaScene) mutate(t *testing.T, method, path string, body any) installruntime.Operation {
	t.Helper()
	ctx := s.f.given.ctx
	var result struct {
		installruntime.Operation
		RPCCode *int `json:"code"`
	}
	code, err := s.writer.wire.JSON(ctx, method, path, s.f.operator.Bearer(), body, &result)
	if code != 0 && code != http.StatusOK {
		recordNativeAccessLabelMutationFailure(t, s.f, "nested", result.ID)
		if result.RPCCode != nil {
			t.Fatalf("%s %s: HTTP %d, код gRPC %d", method, path, code, *result.RPCCode)
		}
		t.Fatalf("%s %s: HTTP %d", method, path, code)
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, "%s %s", method, path)
	require.NotEmpty(t, result.ID)
	observed, err := s.reader.wire.AwaitOperation(ctx, s.f.operator.Bearer(), installruntime.Operation{ID: result.ID})
	if err != nil {
		recordNativeAccessLabelMutationFailure(t, s.f, "nested", result.ID)
	}
	require.NoError(t, err)
	require.True(t, observed.Done)
	require.Nil(t, observed.Error)
	return observed
}

func (s *nestedReplicaScene) assertMetadata(t *testing.T, value string) {
	t.Helper()
	var obj struct {
		ResourceType, ResourceID string
		Labels, AccessLabels     map[string]string
	}
	code, err := s.reader.wire.JSON(s.f.given.ctx, http.MethodGet, s.metadataPath(), s.f.operator.Bearer(), nil, &obj)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "registry.registries", obj.ResourceType)
	require.Equal(t, s.registry, obj.ResourceID)
	require.Equal(t, map[string]string{"team": "before"}, obj.Labels)
	require.Equal(t, map[string]string{"team": value}, obj.AccessLabels)
}
