// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
)

type ridLifecycleOperation = installruntime.Operation
type ridLifecycleWorld struct {
	f                                       *installationNativeWorld
	delivery                                installruntime.DeliveryInput
	deliveryProcess                         *installruntime.Process
	accounts                                []string
	issuer                                  *installruntime.StandingCreator
	issuerToken                             string
	pull, push, project, object, repository string
	gd                                      *iamv1.GrantDelegation
}

func ridLifecycleDelivery(t *testing.T, systemClass bool) installruntime.RIDDeliveryFixture {
	t.Helper()
	return ridLifecycleDeliveryWithReaderBinding(t, systemClass, true)
}

func ridLifecycleDeliveryWithReaderBinding(t *testing.T, systemClass, readerBinding bool) installruntime.RIDDeliveryFixture {
	t.Helper()
	raw, err := os.ReadFile("../../internal/manifest/testdata/registry.delegation-fixture.yaml")
	require.NoError(t, err)
	raw, err = publicreadfixture.WithWrites(raw)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	subjects := []string{"SUBJECT_TYPE_SERVICE_ACCOUNT"}
	if systemClass {
		subjects = append(subjects, "SUBJECT_TYPE_SYSTEM_CLASS")
	}
	seed := map[string]any{
		"serviceAccounts":  []any{map[string]any{"account": "system", "name": "rid-public-issuer", "description": "Generic RID issuer exercises only its explicitly installed grant delegation"}, map[string]any{"account": "system", "name": "kacho-registry", "description": "Existing module writer identity registers lawful resource targets for generic RID tests"}},
		"joins":            []any{map[string]any{"serviceAccount": map[string]any{"account": "system", "name": "kacho-registry"}, "group": map[string]any{"account": "system", "name": "module-relation-writers"}, "why": "Generic RID fixture uses the existing module writer mechanism"}},
		"grantDelegations": []any{map[string]any{"delegate": map[string]any{"account": "system", "name": "rid-public-issuer"}, "roleIds": []string{"registry.puller"}, "targetTypes": []string{"registry.registries"}, "subjectTypes": subjects}},
	}
	if readerBinding {
		seed["groups"] = []any{map[string]any{"account": "system", "name": "rid-public-readers", "description": "Fixture reader group receives the delivered read role without granting issuer admin authority"}}
		seed["accessBindings"] = []any{map[string]any{"subjects": []any{map[string]any{"type": "group", "name": "rid-public-readers"}}, "roleId": "registry.puller", "scopeType": "iam.cluster", "scopeId": "cluster_root", "target": "allInScope"}}
	}
	doc["seed"] = seed
	raw, err = yaml.Marshal(doc)
	require.NoError(t, err)
	// Проверяем точный порождённый вход штатным производственным парсером до
	// создания любой базы/нативного процесса. Это не применяет модель или посев.
	_, err = manifest.Load(raw)
	require.NoError(t, err, "generated lifecycle delivery must pass ordinary manifest validation")
	return installruntime.RIDDeliveryFixture{First: raw}
}
func (f *installationNativeWorld) ridRequest(t *testing.T, method, path, bearer string, body any) (int, json.RawMessage) {
	t.Helper()
	var raw json.RawMessage
	code, err := f.wire.JSON(f.given.ctx, method, path, bearer, body, &raw)
	require.NoError(t, err)
	return code, raw
}
func (f *installationNativeWorld) ridOperation(t *testing.T, method, path, bearer string, body any, wantCode int) ridLifecycleOperation {
	t.Helper()
	code, raw := f.ridRequest(t, method, path, bearer, body)
	require.Equal(t, 200, code)
	var op ridLifecycleOperation
	require.NoError(t, json.Unmarshal(raw, &op))
	require.NotEmpty(t, op.ID)
	ctx, cancel := context.WithTimeout(f.given.ctx, 30*time.Second)
	defer cancel()
	for !op.Done {
		select {
		case <-ctx.Done():
			t.Fatal("ordinary lifecycle Operation did not complete")
		case <-time.After(25 * time.Millisecond):
		}
		code, raw = f.ridRequest(t, http.MethodGet, "/operations/"+op.ID, bearer, nil)
		require.Equal(t, 200, code)
		previous := op.ID
		require.NoError(t, json.Unmarshal(raw, &op))
		require.Equal(t, previous, op.ID)
	}
	if wantCode == 0 {
		f.requireLifecycleOperationSucceeded(t, method, path, op)
	} else {
		require.NotNil(t, op.Error)
		require.Equal(t, wantCode, op.Error.Code)
	}
	return op
}

func (f *installationNativeWorld) requireLifecycleOperationSucceeded(t *testing.T, method, path string, op ridLifecycleOperation) {
	t.Helper()
	if op.Error != nil {
		reportRIDLifecycleOperationFailure(t, method, path, op)
		recordNativeAccessLabelMutationFailure(t, f, method+" "+path, op.ID)
	}
	require.Nil(t, op.Error)
	require.NotEmpty(t, op.Response)
}

// Keep this logger visible to testing.T so the collector can bind the marker
// to its exact source line and the terminal assertion in ridOperation.
func reportRIDLifecycleOperationFailure(t *testing.T, method, path string, op ridLifecycleOperation) {
	test := t.Name()
	rid05 := strings.HasPrefix(test, "TestRID_05_CreatorDeletionAndNewID/")
	const rid06Recovery = "TestRID_06_RevokeDuringApply/explicit_C_Create_recovery_preserves_revoked_history_and_new_issuer_grant_works/"
	rid06 := test == rid06Recovery+"S1" || test == rid06Recovery+"S2"
	rid07 := strings.HasPrefix(test, "TestRID_07_ExistingPairConflict/")
	if !(rid05 || rid06 || rid07 || strings.HasPrefix(test, "TestRID_03_DelegatedGrantAndIssuerBounds/")) ||
		!(strings.HasSuffix(test, "/S1") || strings.HasSuffix(test, "/S2")) ||
		!op.Done || op.Error == nil {
		return
	}
	code := op.Error.Code
	if code < int(codes.Canceled) || code > int(codes.Unauthenticated) {
		return
	}
	var family string
	switch method {
	case http.MethodPost:
		switch path {
		case "/iam/v1/accounts":
			family = "account-create"
		case "/iam/v1/projects":
			family = "project-create"
		case "/iam/v1/serviceAccounts":
			family = "service-account-create"
		case "/iam/v1/accessBindings":
			family = "access-binding-create"
		case "/iam/v1/grantDelegations":
			family = "grant-delegation-create"
		default:
			id, hasPrefix := strings.CutPrefix(path, "/iam/v1/grantDelegations/")
			id, hasSuffix := strings.CutSuffix(id, ":revoke")
			if rid07 && hasPrefix && hasSuffix && ids.IsValid(id, domain.PrefixGrantDelegation) {
				family = "grant-delegation-revoke"
			}
		}
	case http.MethodDelete:
		suffix, ok := strings.CutPrefix(path, "/iam/v1/serviceAccounts/")
		parts := strings.Split(suffix, "/")
		if !rid05 || !ok || !ids.IsValid(parts[0], domain.PrefixServiceAccount) {
			return
		}
		switch {
		case len(parts) == 1:
			family = "service-account-delete"
		case len(parts) == 3 && parts[1] == "keys" && domain.SAOAuthClientID(parts[2]).Validate() == nil:
			family = "service-account-key-revoke"
		}
	}
	if family == "" || rid06 && !slices.Contains([]string{"project-create", "service-account-create", "access-binding-create"}, family) {
		return
	}
	rollback := code == int(codes.Aborted) && len(op.Response) == 0 &&
		op.Error.Message == iamerr.SerializationConflictTerminalText
	t.Logf("RID_LIFECYCLE_OPERATION_FAILURE family=%s code=%d rollback=%t", family, code, rollback)
}

func ridResponseID(t *testing.T, op ridLifecycleOperation) string {
	t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(op.Response, &out))
	require.NotEmpty(t, out.ID)
	return out.ID
}
func (f *installationNativeWorld) ridSA(t *testing.T, account, name string) string {
	return f.ridOperatorID(t, f.ridOperation(t, "POST", "/iam/v1/serviceAccounts", f.operator.Bearer(), map[string]any{"accountId": account, "name": name}, 0))
}

func (f *installationNativeWorld) prepareRIDGrantee(t *testing.T, account, name string) string {
	t.Helper()
	op, err := f.wire.PrepareLifecycleGrantee(f.given.ctx, f.operator, account, name)
	if op.Error != nil {
		f.requireLifecycleOperationSucceeded(t, http.MethodPost, "/iam/v1/serviceAccounts", op.Operation)
	}
	require.NoError(t, err)
	f.requireRIDGranteeCreation(t, op, account)
	return op.RecipientID
}
func (f *installationNativeWorld) ridList(t *testing.T, path, field string, query url.Values) []json.RawMessage {
	t.Helper()
	if query == nil {
		query = url.Values{}
	}
	query.Set("pageSize", "2")
	token := ""
	seen := map[string]bool{}
	var all []json.RawMessage
	for {
		require.False(t, seen[token], "public pagination token repeated")
		seen[token] = true
		query.Set("pageToken", token)
		code, raw := f.ridRequest(t, "GET", path+"?"+query.Encode(), f.operator.Bearer(), nil)
		require.Equal(t, 200, code)
		var page map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &page))
		var rows []json.RawMessage
		if page[field] != nil {
			require.NoError(t, json.Unmarshal(page[field], &rows))
		}
		require.LessOrEqual(t, len(rows), 2)
		all = append(all, rows...)
		token = ""
		if page["nextPageToken"] != nil {
			require.NoError(t, json.Unmarshal(page["nextPageToken"], &token))
		}
		if token == "" {
			return all
		}
	}
}
func (f *installationNativeWorld) ridToken(t *testing.T, key *installruntime.StandingCreator) string {
	t.Helper()
	token, err := f.wire.ExchangeLifecycleKey(f.given.ctx, key, "https://kaname.local", "https://kaname.local", func(secret string) { f.secrets = append(f.secrets, secret) })
	// Не печатаем токен/PEM через значения утверждений.
	f.secrets = append(f.secrets, token.Bearer, token.Assertion)
	require.NoError(t, err)
	require.NotEmpty(t, token.Bearer)
	return token.Bearer
}
func (f *installationNativeWorld) ridKey(t *testing.T, id, account, label string) *installruntime.StandingCreator {
	t.Helper()
	key, err := f.wire.IssueStandingKey(f.given.ctx, f.operator, id, account, filepath.Join(f.session.Root, label+".credential.json"), func(secret string) { f.secrets = append(f.secrets, secret) })
	require.NoError(t, err)
	f.secrets = append(f.secrets, key.SecretMaterial()...)
	raw, err := os.ReadFile(key.CredentialFile)
	require.NoError(t, err)
	f.secrets = append(f.secrets, string(raw))
	f.requirePublicKeyReceipt(t, key)
	return key
}
func (f *installationNativeWorld) ridAdmin(t *testing.T, id string, grant bool) {
	t.Helper()
	f.renewOperator(t, f.given.ctx)
	conn, err := f.wire.Gateway(f.wire.InternalGatewayAddress())
	require.NoError(t, err)
	defer conn.Close()
	client := iamv1.NewInternalClusterServiceClient(conn)
	var raw []byte
	if grant {
		op, e := client.GrantAdmin(f.operator.GatewayContext(f.given.ctx), &iamv1.GrantClusterAdminRequest{SubjectType: iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, SubjectId: id})
		require.NoError(t, e)
		raw, err = protojson.Marshal(op)
	} else {
		op, e := client.RevokeAdmin(f.operator.GatewayContext(f.given.ctx), &iamv1.RevokeClusterAdminRequest{SubjectType: iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, SubjectId: id})
		require.NoError(t, e)
		raw, err = protojson.Marshal(op)
	}
	require.NoError(t, err)
	var adminOp installruntime.Operation
	require.NoError(t, json.Unmarshal(raw, &adminOp))
	require.True(t, adminOp.Done)
	require.Nil(t, adminOp.Error)
	require.NotEmpty(t, adminOp.Response)
	require.NoError(t, f.wire.ConfirmPublicReceipt(f.given.ctx, f.operator.Bearer(), adminOp.ID))
	ctx, cancel := context.WithTimeout(f.given.ctx, 20*time.Second)
	defer cancel()
	for {
		admins, e := client.ListAdmins(f.operator.GatewayContext(ctx), &iamv1.ListClusterAdminsRequest{})
		require.NoError(t, e)
		found, independentO := false, false
		for _, a := range admins.Admins {
			if a.SubjectId == id && a.SubjectType == iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT {
				found = true
			}
			if a.SubjectId == f.operator.UserID() && a.SubjectType == iamv1.ClusterGrantSubjectType_USER {
				independentO = true
			}
		}
		require.True(t, independentO)
		if found == grant {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("admin transition not materialized")
		case <-time.After(25 * time.Millisecond):
		}
	}
}
func newRIDLifecycleWorld(t *testing.T, mode string, systemClass bool) *ridLifecycleWorld {
	return newRIDLifecycleWorldAccounts(t, mode, systemClass, nil)
}

// Необязательная подготовка фикстуры использует ту же полную нативную установку и публичные F7-F10.
func newRIDLifecycleWorldAccounts(t *testing.T, mode string, systemClass bool, setup func(*testing.T, *installationNativeWorld) []string) *ridLifecycleWorld {
	return newRIDLifecycleWorldConfigured(t, mode, systemClass, setup, nativeWorldOptions{})
}

func (f *installationNativeWorld) useFullLifecycleDelivery(t *testing.T) {
	t.Helper()
	require.NotNil(t, f.protectedAuthority)
	f.protectedAuthority.fullDelivery = true
	f.session.Environment = nativeAccessLabelEnvironment(f.session.Environment, map[string]string{
		"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS": "true",
	})
}

func newRIDLifecycleWorldConfigured(t *testing.T, mode string, systemClass bool, setup func(*testing.T, *installationNativeWorld) []string, options nativeWorldOptions) *ridLifecycleWorld {
	t.Helper()
	// Registration can expand the effects of a cluster-wide reader binding.
	// This world gives W Grant only in the tenant that owns the test project.
	manifests := ridLifecycleDeliveryWithReaderBinding(t, systemClass, false)
	f := newInstallationNativeWorldConfigured(t, 7200, "", true, true, options)

	// Конструктор уже сравнил полный штатный каталог до/после базы,
	// записал настоящие квитанции отсутствия поставки и проверил нулевую поставку I/W/GD.

	accounts := []string{f.tenantID}
	if mode == "S2" {
		if setup != nil {
			accounts = setup(t, f)
		} else {
			accounts = f.createRID02Accounts(t)
		}
	}
	f.writerPlan = installruntime.RegistryRegistrationWriterPlan(accounts)
	in := installruntime.DeliveryInput{RegistrationWriters: f.writerPlan, Manifests: manifests, CredentialFile: f.creator.CredentialFile}
	if mode == "S1" {
		in.TenantAccountID = &f.tenantID
	}
	// The initial installation still authenticates C and installs its delegation.
	// The later ordinary and delegated Binding.Create calls use the FULL writer.
	f.useFullLifecycleDelivery(t)
	deliveryProcess := f.apply(t, in)
	requireNativeOK(t, deliveryProcess, len(accounts))
	convergenceCtx, cancelConvergence := context.WithTimeout(f.given.ctx, 30*time.Second)
	convergenceErr := deliveryProcess.AwaitReady(convergenceCtx, func(ctx context.Context) error {
		return rid01BindingConvergenceReady(ctx, deliveryProcess.StdoutPath)
	})
	cancelConvergence()
	require.NoError(t, convergenceErr, "delivery serve must finish binding convergence before lifecycle operations")
	f.renewOperator(t, f.given.ctx)
	w := &ridLifecycleWorld{f: f, delivery: in, deliveryProcess: deliveryProcess, accounts: accounts}
	var issuerID, writerID string
	for _, raw := range f.ridList(t, "/iam/v1/serviceAccounts", "serviceAccounts", url.Values{"accountId": {f.baseline.SystemID}}) {
		var sa iamv1.ServiceAccount
		require.NoError(t, protojson.Unmarshal(raw, &sa))
		if sa.Name == "kacho-registry" {
			require.Empty(t, writerID)
			writerID = sa.Id
		}
		if sa.Name == "rid-public-issuer" {
			require.Empty(t, issuerID)
			issuerID = sa.Id
		}
	}
	require.NotEmpty(t, issuerID)
	require.Equal(t, authzguard.ServiceAccountIDForService("registry"), writerID)
	require.NotEqual(t, issuerID, writerID)
	var writer iamv1.ServiceAccount
	f.publicRead(t, "/iam/v1/serviceAccounts/"+writerID, &writer)
	require.Equal(t, "kacho-registry", writer.Name)
	require.Equal(t, f.baseline.SystemID, writer.AccountId)
	rosterFound := false
	for _, entry := range f.session.Environment {
		if strings.HasPrefix(entry, "KANAME_AUTHN__MODULE_IDENTITIES=") {
			for _, identity := range strings.Split(strings.TrimPrefix(entry, "KANAME_AUTHN__MODULE_IDENTITIES="), ",") {
				if identity == "kaname/kacho-registry=module-writer@internal" {
					rosterFound = true
				}
			}
		}
	}
	require.True(t, rosterFound)
	writerGroupFound := false
	for _, raw := range f.ridList(t, "/iam/v1/groups", "groups", url.Values{"accountId": {f.baseline.SystemID}}) {
		var group iamv1.Group
		require.NoError(t, protojson.Unmarshal(raw, &group))
		if group.Name != "module-relation-writers" {
			continue
		}
		require.False(t, writerGroupFound)
		writerGroupFound = true
		writerMember := false
		for _, raw := range f.ridList(t, "/iam/v1/groups/"+group.Id+":listMembers", "members", nil) {
			var member iamv1.GroupMember
			require.NoError(t, protojson.Unmarshal(raw, &member))
			require.False(t, member.MemberType == "service_account" && member.MemberId == issuerID, "I must not be a module writer")
			if member.MemberType == "service_account" && member.MemberId == writerID {
				writerMember = true
			}
		}
		require.True(t, writerMember)
	}
	require.True(t, writerGroupFound)
	require.NotEqual(t, f.creator.ID, issuerID)
	requireNativeAuthority(t, f.given, "service_account", issuerID, 0)
	var tenantAdminRole string
	for _, raw := range f.ridList(t, "/iam/v1/roles", "roles", nil) {
		var role iamv1.Role
		require.NoError(t, protojson.Unmarshal(raw, &role))
		switch role.Name {
		case "registry.puller":
			w.pull = role.Id
		case "registry.pusher":
			w.push = role.Id
		case "iam.account.admin":
			require.Empty(t, tenantAdminRole)
			require.Equal(t, domain.ClusterSingletonID, role.GetClusterId())
			tenantAdminRole = role.Id
		}
	}
	require.NotEmpty(t, w.pull)
	require.NotEmpty(t, w.push)
	require.NotEqual(t, w.pull, w.push)
	for _, account := range accounts {
		list := w.delegations(t, account)
		require.Len(t, list, 1)
		gd := list[0]
		require.Equal(t, issuerID, gd.Delegate.Id)
		require.Equal(t, f.creator.ID, gd.DelegatedBy.Id)
		require.Equal(t, "service_account", gd.DelegatedBy.Type)
		require.Equal(t, []string{w.pull}, gd.RoleIds)
		require.Equal(t, []string{"registry.registries"}, gd.TargetTypes)
		expected := []iamv1.SubjectType{iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT}
		if systemClass {
			expected = append(expected, iamv1.SubjectType_SUBJECT_TYPE_SYSTEM_CLASS)
		}
		require.ElementsMatch(t, expected, gd.SubjectTypes)
		require.Equal(t, iamv1.GrantDelegation_ACTIVE, gd.Status)
		if account == f.tenantID {
			w.gd = gd
		}
	}
	w.issuer = f.ridKey(t, issuerID, f.baseline.SystemID, "issuer")
	w.issuerToken = f.ridToken(t, w.issuer)
	w.project = f.ridOperatorID(t, f.ridOperation(t, "POST", "/iam/v1/projects", f.operator.Bearer(), map[string]any{"accountId": f.tenantID, "name": "rid-public-project"}, 0))
	var project iamv1.Project
	f.publicRead(t, "/iam/v1/projects/"+w.project, &project)
	require.Equal(t, w.project, project.Id)
	require.Equal(t, f.tenantID, project.AccountId, "actual project belongs to the grant scope")
	require.NotEmpty(t, tenantAdminRole)
	grantNativeRegistryAccountAdmin(t, f, f.tenantID, tenantAdminRole, writerID)
	w.object = "rid-native-registry"
	w.repository = "rid-native-repository"
	conn, err := f.wire.ModuleWriter(filepath.Join(f.session.Root, "pki"))
	require.NoError(t, err)
	defer conn.Close()
	module := iamv1.NewInternalIAMServiceClient(conn)
	for _, entry := range []struct {
		modelType, dottedType, id, pointer, parentType, parentID string
		chain                                                    []string
	}{
		{"registry_registry", "registry.registries", w.object, "project", "project", w.project, []string{"project:" + w.project, "account:" + f.tenantID}},
		{"registry_repository", "registry.repositories", w.repository, "parent", "registry_registry", w.object, []string{"registry_registry:" + w.object, "project:" + w.project, "account:" + f.tenantID}},
	} {
		object := entry.modelType + ":" + entry.id
		// До записи наблюдаем фактически применённую политику: имя модели, точечный
		// тип каталога, структурный указатель и явно разрешённые записи владельца.
		var dotted string
		var names, types, writes []string
		require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT dotted,parent_names,parent_types,writes FROM kaname.catalog_resource WHERE object_type=$1 AND live`, entry.modelType).Scan(&dotted, &names, &types, &writes))
		require.Equal(t, entry.dottedType, dotted)
		require.Equal(t, []string{entry.pointer}, names)
		require.Equal(t, []string{entry.parentType}, types)
		require.Contains(t, writes, "owner:user")
		// Существующий протокол RegisterResource выводит родительство из
		// факта указателя. Запись владельца не может неявно создать этот факт.
		// Реестр следует существующему производителю seed_registry_resource; репозиторий
		// следует тому же протоколу с уже зарегистрированным контейнером в качестве родителя.
		for _, tuple := range []struct{ subject, relation string }{
			{entry.parentType + ":" + entry.parentID, entry.pointer},
			{"user:" + f.operator.UserID(), "owner"},
		} {
			_, err = module.RegisterResource(f.given.ctx, &iamv1.RegisterResourceRequest{SubjectId: tuple.subject, Relation: tuple.relation, Object: object, ParentProjectId: w.project, ParentAccountId: f.tenantID, ParentChain: entry.chain, SourceVersion: timestamppb.Now()})
			require.NoError(t, err, "ordinary registration %s relation %s", entry.dottedType, tuple.relation)
			check, e := module.Check(f.given.ctx, &iamv1.CheckRequest{SubjectId: tuple.subject, Relation: tuple.relation, Object: object, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
			require.NoError(t, e)
			require.True(t, check.Allowed, "actual registered pointer/owner")
		}
		// Наблюдаем результат в словаре каталога и полную упорядоченную
		// цепочку в словаре модели; наблюдатели не пишут доменное состояние.
		var parentProject, parentAccount string
		var chain []string
		require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT m.parent_project_id,m.parent_account_id,
 (SELECT COALESCE(array_agg(e.parent_type||':'||e.parent_id ORDER BY e.depth),ARRAY[]::text[]) FROM kaname.resource_parent_edge e WHERE e.object_type=$3 AND e.object_id=$2)
 FROM kaname.resource_mirror m WHERE m.object_type=$1 AND m.object_id=$2`, entry.dottedType, entry.id, entry.modelType).Scan(&parentProject, &parentAccount, &chain))
		require.Equal(t, w.project, parentProject)
		require.Equal(t, f.tenantID, parentAccount)
		require.Equal(t, entry.chain, chain)
	}

	for _, account := range accounts {
		writerAdmin, e := module.Check(f.given.ctx, &iamv1.CheckRequest{SubjectId: "service_account:" + writerID, Relation: "admin", Object: "account:" + account, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
		require.NoError(t, e)
		require.Equal(t, account == f.tenantID, writerAdmin.Allowed, "W has Grant only in the fixture tenant")
		for _, subject := range []string{issuerID, f.creator.ID} {
			judged, e := module.Check(f.given.ctx, &iamv1.CheckRequest{SubjectId: "service_account:" + subject, Relation: "admin", Object: "account:" + account, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
			require.NoError(t, e)
			// Кластерный администратор C может подразумевать администратора учётной записи в модели отношений.
			// Издатель не должен иметь ни того, ни другого; прямые выдачи C в тенанте проверяются при выводе из обращения.
			if subject == issuerID {
				require.False(t, judged.Allowed, "I must not acquire account administrator authority")
			}
		}
	}
	return w
}
func (w *ridLifecycleWorld) delegations(t *testing.T, account string) []*iamv1.GrantDelegation {
	t.Helper()
	var out []*iamv1.GrantDelegation
	for _, raw := range w.f.ridList(t, "/iam/v1/grantDelegations", "grantDelegations", url.Values{"accountId": {account}}) {
		gd := new(iamv1.GrantDelegation)
		require.NoError(t, protojson.Unmarshal(raw, gd))
		var got iamv1.GrantDelegation
		w.f.publicRead(t, "/iam/v1/grantDelegations/"+gd.Id, &got)
		require.True(t, proto.Equal(gd, &got))
		out = append(out, gd)
		var creator, delegate, status string
		var created time.Time
		require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT delegated_by_id,delegate_id,status,created_at FROM kaname.grant_delegations WHERE id=$1`, gd.Id).Scan(&creator, &delegate, &status, &created))
		require.Equal(t, creator, gd.DelegatedBy.Id)
		require.Equal(t, delegate, gd.Delegate.Id)
		require.Equal(t, status, gd.Status.String())
		requireNativePublicCreatedAt(t, created, gd.CreatedAt)
	}
	var count int
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT count(*) FROM kaname.grant_delegations WHERE account_id=$1`, account).Scan(&count))
	require.Len(t, out, count)
	return out
}
func (w *ridLifecycleWorld) bindingInput(subjectType, subject, role, targetType, target string) map[string]any {
	return map[string]any{"subjectType": subjectType, "subjectId": subject, "roleId": role, "scopeType": "iam.account", "scopeId": w.f.tenantID, "target": map[string]any{"resources": map[string]any{"resources": []any{map[string]any{"type": targetType, "id": target}}}}}
}
func (w *ridLifecycleWorld) grant(t *testing.T, body any) *iamv1.AccessBinding {
	t.Helper()
	rawRequest, err := json.Marshal(body)
	require.NoError(t, err)
	var request iamv1.CreateAccessBindingRequest
	require.NoError(t, protojson.Unmarshal(rawRequest, &request))
	beforeBindings, beforeOperations := w.grantIdentityCensus(t)
	op := w.f.ridOperation(t, "POST", "/iam/v1/accessBindings", w.issuerToken, body, 0)
	require.NotContains(t, beforeOperations, op.ID)
	stored := w.f.ridPrimaryOutcome(t, w.f.given.ctx, op, "service_account", w.issuer.ID)
	var binding iamv1.AccessBinding
	var response, metadata anypb.Any
	require.NoError(t, protojson.Unmarshal(stored.Response, &response))
	require.True(t, response.MessageIs(&binding))
	require.NoError(t, response.UnmarshalTo(&binding))
	require.NoError(t, protojson.Unmarshal(stored.Metadata, &metadata))
	var creation iamv1.CreateAccessBindingMetadata
	require.True(t, metadata.MessageIs(&creation))
	require.NoError(t, metadata.UnmarshalTo(&creation))
	require.Equal(t, binding.Id, creation.AccessBindingId)
	require.Equal(t, request.ScopeId, creation.AccountId) // настоящая запрошенная учётная запись, включая каноническую первую запись S2
	require.NotEmpty(t, binding.Id)
	require.NotContains(t, beforeBindings, binding.Id)
	w.requireGrantRequest(t, &request, &binding)
	var got iamv1.AccessBinding
	var materialized *timestamppb.Timestamp
	observationCtx, cancelObservation := context.WithTimeout(w.f.given.ctx, 5*time.Second)
	defer cancelObservation()
	for {
		before := w.primaryBindingMaterializedAt(t, observationCtx, binding.Id)
		var raw json.RawMessage
		code, err := w.f.wire.JSON(observationCtx, http.MethodGet, "/iam/v1/accessBindings/"+binding.Id, w.f.operator.Bearer(), nil, &raw)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code, "ordinary independent O read")
		require.NoError(t, protojson.Unmarshal(raw, &got))
		materialized = w.primaryBindingMaterializedAt(t, observationCtx, binding.Id)
		w.recordGrantProjection(t, &binding, &got)
		// Обрамляем публичное чтение независимыми наблюдениями PRIMARY. Повторяем
		// только движущийся журнал, а не несовпадение проверяемого ответа API.
		// Null допустим; это не барьер, требующий материализации.
		require.NoError(t, observationCtx.Err(), "materialization observation deadline exceeded")
		if proto.Equal(before, materialized) {
			break
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-observationCtx.Done():
			timer.Stop()
			require.NoError(t, observationCtx.Err(), "materialization ledger did not stabilize across Get")
		case <-timer.C:
		}
	}
	if at := binding.MaterializedAt; at != nil {
		// Operation.done не обещает это наблюдаемое значение, но, если оно передано, его
		// исторический момент должен соблюдать те же границы точности и срока.
		require.NoError(t, at.CheckValid())
		require.Zero(t, at.Nanos)
		require.NotNil(t, binding.CreatedAt)
		require.False(t, at.AsTime().Before(binding.CreatedAt.AsTime()))
		require.NotNil(t, materialized, "response claims materialization without an ACTIVE ledger member")
		require.False(t, at.AsTime().After(materialized.AsTime()))
	}
	expectedGet := proto.Clone(&binding).(*iamv1.AccessBinding)
	expectedGet.MaterializedAt = materialized
	require.True(t, proto.Equal(expectedGet, &got), "Get must equal Operation response plus independently observed materialized_at")
	w.requireGrantRequest(t, &request, &got)
	require.Equal(t, iamv1.AccessBinding_ACTIVE, got.Status)
	require.Equal(t, w.gd.Id, got.DelegationId)
	var resource string
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT resource_id FROM kaname.operations WHERE id=$1`, op.ID).Scan(&resource))
	require.Equal(t, binding.Id, resource)
	afterBindings, afterOperations := w.grantIdentityCensus(t)
	require.ElementsMatch(t, append(beforeBindings, binding.Id), afterBindings)
	require.ElementsMatch(t, append(beforeOperations, op.ID), afterOperations)
	return &got
}
func (w *ridLifecycleWorld) snapshot(t *testing.T) string {
	t.Helper()
	var s string
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT jsonb_build_array(COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY id) FROM kaname.grant_delegations g),'[]'),COALESCE((SELECT jsonb_agg(to_jsonb(b) ORDER BY id) FROM kaname.access_bindings b),'[]'))::text`).Scan(&s))
	return s
}
func (w *ridLifecycleWorld) denied(t *testing.T, path, bearer string, body any) {
	t.Helper()
	before := w.snapshot(t)
	var n int
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT count(*) FROM kaname.operations`).Scan(&n))
	code, raw := w.f.ridRequest(t, "POST", path, bearer, body)
	require.Equal(t, 403, code)
	var refusal struct {
		Code        int
		Message, ID string
	}
	require.NoError(t, json.Unmarshal(raw, &refusal))
	require.Equal(t, 7, refusal.Code)
	require.Equal(t, "permission denied", refusal.Message)
	require.Empty(t, refusal.ID)
	var after int
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT count(*) FROM kaname.operations`).Scan(&after))
	require.Equal(t, n, after)
	require.Equal(t, before, w.snapshot(t))
}
func (w *ridLifecycleWorld) refusedApply(t *testing.T, want installationResult) {
	w.refusedApplyObserved(t, want, nil)
}
func (w *ridLifecycleWorld) refusedApplyObserved(t *testing.T, want installationResult, checkpoint func()) {
	w.refusedApplyRun(t, want, false, func(_ *installruntime.Process) {
		if checkpoint != nil {
			checkpoint()
		}
	})
}

func (w *ridLifecycleWorld) refusedApplyProcessObserved(t *testing.T, want installationResult, checkpoint func(*installruntime.Process)) {
	w.refusedApplyRun(t, want, true, checkpoint)
}

func (w *ridLifecycleWorld) refusedApplyRun(t *testing.T, want installationResult, debug bool, checkpoint func(*installruntime.Process)) {
	t.Helper()
	f := w.f
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	require.NoError(t, f.session.Stop(stop))
	cancel()
	before := w.snapshot(t)
	watch := f.wire.StartReadinessWatch(f.given.ctx)
	defer watch.Stop()
	spawnAt := time.Now().UTC()
	input := w.delivery
	if debug {
		// Только две последовательные скобки используют существующий диагностический уровень.
		input.ExtraConfig = maps.Clone(input.ExtraConfig)
		if input.ExtraConfig == nil {
			input.ExtraConfig = map[string]any{}
		}
		logger := map[string]any{}
		if old, ok := input.ExtraConfig["logger"].(map[string]any); ok {
			logger = maps.Clone(old)
		}
		logger["level"] = "debug"
		input.ExtraConfig["logger"] = logger
	}
	p, err := f.session.StartDelivery(f.given.ctx, input)
	require.NoError(t, err)
	ctx, c := context.WithTimeout(f.given.ctx, 60*time.Second)
	defer c()
	err = p.Wait(ctx)
	samples := watch.Stop()
	evidence, marshalErr := json.Marshal(map[string]any{"spawnAt": spawnAt, "terminalObservedAt": time.Now().UTC(), "samples": samples})
	require.NoError(t, marshalErr)
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(p.StdoutPath), "refused-readiness.json"), evidence, 0600))
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 1, exit.ExitCode())
	require.NotEmpty(t, samples)
	require.False(t, samples[0].FinishedAt.After(spawnAt))
	require.True(t, samples[0].TransportFailed)
	for _, s := range samples {
		require.NotEqual(t, 200, s.HTTPStatus)
	}
	results, e := p.Results()
	require.NoError(t, e)
	require.Len(t, results, 1)
	var got installationResult
	require.NoError(t, json.Unmarshal(results[0], &got))
	require.Equal(t, want, got)
	require.Equal(t, before, w.snapshot(t))
	err = f.session.Stop(ctx)
	var same *exec.ExitError
	require.ErrorAs(t, err, &same)
	require.Equal(t, 1, same.ExitCode())
	if checkpoint != nil {
		checkpoint(p)
	}
	// Восстанавливаем только штатные слушатели/каталог, БЕЗ объявлений делегирования.
	// Выведенный/удалённый C остаётся неизменным и не даёт полномочий этому пути.
	w.catalogOnly(t)
	require.Equal(t, before, w.snapshot(t))
}
func (w *ridLifecycleWorld) gdCreateBody(account, delegate string) map[string]any {
	return map[string]any{"accountId": account, "delegate": map[string]any{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": delegate}, "roleIds": []string{w.pull}, "targetTypes": []string{"registry.registries"}, "subjectTypes": []string{"SUBJECT_TYPE_SERVICE_ACCOUNT"}}
}
func (w *ridLifecycleWorld) catalogOnly(t *testing.T) {
	t.Helper()
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(w.delivery.Manifests.First, &doc))
	seed, ok := doc["seed"].(map[string]any)
	require.True(t, ok)
	delete(seed, "grantDelegations")
	raw, err := yaml.Marshal(doc)
	require.NoError(t, err)
	input := installruntime.RIDDeliveryFixture{First: raw}
	dir := w.f.prepareDeliveryMount(t, input, false)
	p, err := w.f.session.StartMountedCatalogOnly(w.f.given.ctx, input, w.delivery.RegistrationWriters, dir)
	require.NoError(t, err)
	require.NoError(t, p.OwnsListeners(9090, 9091, 9095, 9096, 9097, 9098, 9099, 9100))
	results, err := p.Results()
	require.NoError(t, err)
	require.Empty(t, results, "no delegation stage was requested")
	// После отказа новая служба восстанавливает и роли, и привязки.
	// До снимка и следующей записи ждём завершения обоих проходов.
	ready, cancel := context.WithTimeout(w.f.given.ctx, 90*time.Second)
	defer cancel()
	ridAwaitReapplyConvergenceWithin(t, ready, p, "after catalog-only restore")
	w.f.renewOperator(t, w.f.given.ctx)
}

type ridRoleProjectionState struct {
	verbs, refs       string
	failure           *ridRoleVerbFailure
	consumerAdmission *rid11ConsumerAdmissionSample
}

type ridRoleVerbFailure struct {
	Stage                      string                              `json:"first_failure_stage"`
	Class                      string                              `json:"first_failure_class"`
	Cancel                     *kanamerepo.InstallationQueryCancel `json:"first_query_cancel"`
	examined, reseeded, failed int
	completed                  bool
}

// Дополнение к уже распознанному отказу. Ошибка формата не меняет оценку готовности.
func ridReadRoleVerbFailure(raw []byte, examined, reseeded, failed *int, completed *bool) *ridRoleVerbFailure {
	if examined == nil || reseeded == nil || failed == nil || completed == nil ||
		*examined > 999999 || *reseeded < 0 || *failed <= 0 || *failed > *examined ||
		*reseeded > *examined-*failed || (*completed && *reseeded != *examined-*failed) {
		return nil
	}
	var f ridRoleVerbFailure
	if json.Unmarshal(raw, &f) != nil ||
		!slices.Contains([]string{"open", "open-input", "open-begin", "open-enter-v2", "open-enter-v3", "open-abi-mismatch", "open-confirm-publication", "open-context",
			"read-rules", "read-verbs", "replace-verbs", "regrain-selectors", "commit"}, f.Stage) ||
		!slices.Contains([]string{"deadlock", "serialization", "Aborted", "FailedPrecondition", "InvalidArgument", "Internal",
			"Unavailable", "PermissionDenied", "Canceled", "DeadlineExceeded", "other", "invalid-fence", "semantic-identity",
			"no-row", "transaction-closed", "sql-permission", "sql-undefined-function", "sql-undefined-table",
			"sql-lock-unavailable", "sql-query-canceled", "sql-state", "sql-connection", "sql-other", "connection-open", "result-scan", "source-unconfirmed"}, f.Class) {
		return nil
	}
	if d := f.Cancel; d != nil {
		if f.Class != "sql-query-canceled" || !slices.Contains([]string{"open-begin", "open-enter-v2", "open-enter-v3", "open-confirm-publication"}, f.Stage) ||
			!slices.Contains([]string{"statement-timeout", "user-request", "other"}, d.Reason) ||
			!slices.Contains([]string{"active", "canceled", "deadline"}, d.Context) ||
			!slices.Contains([]string{"unclassified", "global-coordinator", "consumer-admission", "protocol-row", "identity-row", "population-latch"}, d.Site) {
			return nil
		}
	}
	f.examined, f.reseeded, f.failed, f.completed = *examined, *reseeded, *failed, *completed
	return &f
}

func TestRIDRoleVerbCancellationFields(t *testing.T) {
	examined, reseeded, failed, completed := 56, 55, 1, true
	read := func(raw string) *ridRoleVerbFailure {
		return ridReadRoleVerbFailure([]byte(raw), &examined, &reseeded, &failed, &completed)
	}
	const base = `{"first_failure_stage":"open-enter-v2","first_failure_class":"sql-query-canceled"`
	legacy := read(base + "}")
	require.NotNil(t, legacy)
	require.Nil(t, legacy.Cancel)
	const raw = base + `,"first_query_cancel":{"reason":"statement-timeout","context":"active","site":"global-coordinator"}}`
	extended := read(raw)
	require.NotNil(t, extended)
	require.Equal(t, &kanamerepo.InstallationQueryCancel{Reason: "statement-timeout", Context: "active", Site: "global-coordinator"}, extended.Cancel)
	for _, key := range []string{"statement-timeout", "active", "global-coordinator", "sql-query-canceled", "open-enter-v2"} {
		require.Nil(t, read(strings.Replace(raw, key, "private detail", 1)))
	}
}

func ridCatalogRoleProjectionsReady(path string) error {
	_, err := ridCatalogRoleProjectionsProbe(path)
	return err
}

func ridCatalogRoleProjectionsProbe(path string) (ridRoleProjectionState, error) {
	state := ridRoleProjectionState{verbs: "unseen", refs: "unseen"}
	stream, err := os.Open(path)
	if err != nil {
		return state, err
	}
	defer stream.Close()
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 4096), 1024*1024)
	for lines.Scan() {
		var record struct {
			Message   string `json:"msg"`
			Completed *bool  `json:"completed"`
			Examined  *int   `json:"roles_examined"`
			Reseeded  *int   `json:"roles_reseeded"`
			Failed    *int   `json:"roles_failed"`
		}
		if json.Unmarshal(lines.Bytes(), &record) != nil {
			continue
		}
		var projection *string
		switch record.Message {
		case "перепись пересчёта проекции глаголов роли":
			projection = &state.verbs
		case "перепись пересчёта проекции сегментов правила":
			projection = &state.refs
		default:
			continue
		}
		if *projection == "ready" {
			continue
		}
		switch {
		case record.Failed != nil && *record.Failed != 0:
			*projection = "failed"
			if projection == &state.verbs {
				state.failure = ridReadRoleVerbFailure(lines.Bytes(), record.Examined, record.Reseeded, record.Failed, record.Completed)
			}
		case record.Completed == nil || !*record.Completed ||
			record.Examined == nil || record.Reseeded == nil || record.Failed == nil ||
			*record.Examined != *record.Reseeded:
			*projection = "incomplete"
		default:
			*projection = "ready"
		}
		if state.verbs == "ready" && state.refs == "ready" {
			return state, nil
		}
	}
	if err := lines.Err(); err != nil {
		return state, err
	}
	return state, fmt.Errorf("стартовый пересчёт проекций ролей ещё не завершился")
}

// Регистрируется конструктором явного включения до первого Start и подготовки.
// Существующая очистка по умолчанию/RID01 сохраняется.
func (f *installationNativeWorld) ridLifecycleCleanup(t *testing.T) {
	t.Helper()
	if f == nil || f.session == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	if err := f.session.Stop(ctx); err != nil {
		t.Errorf("lifecycle native shutdown: %v", err)
	}
	cancel()
	secrets := append([]string{}, f.secrets...)
	if f.creator != nil {
		secrets = append(secrets, f.creator.SecretMaterial()...)
		if f.creator.CredentialFile != "" {
			raw, err := os.ReadFile(f.creator.CredentialFile)
			if err != nil {
				t.Error("standing credential unavailable for stream audit")
			} else {
				secrets = append(secrets, string(raw))
			}
		}
	}
	for _, p := range f.session.History {
		if p == nil {
			t.Error("nil owned process in lifecycle history")
			continue
		}
		reap, c := context.WithTimeout(context.Background(), 10*time.Second)
		_ = p.Wait(reap)
		if reap.Err() != nil {
			t.Error("lifecycle native reap incomplete")
		}
		c()
		rid02CheckStreams(t, []string{p.StdoutPath, p.StderrPath}, secrets)
	}
}

func (w *ridLifecycleWorld) grantIdentityCensus(t *testing.T) ([]string, []string) {
	t.Helper()
	var bindings, operations []string
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT COALESCE(array_agg(id::text ORDER BY id), ARRAY[]::text[]) FROM kaname.access_bindings`).Scan(&bindings))
	require.NoError(t, w.f.given.pool.QueryRow(w.f.given.ctx, `SELECT COALESCE(array_agg(id::text ORDER BY id), ARRAY[]::text[]) FROM kaname.operations`).Scan(&operations))
	return bindings, operations
}
func (w *ridLifecycleWorld) requireGrantRequest(t *testing.T, request *iamv1.CreateAccessBindingRequest, got *iamv1.AccessBinding) {
	t.Helper()
	subjects := request.Subjects
	if len(subjects) == 0 {
		kind, ok := map[string]iamv1.SubjectType{"user": iamv1.SubjectType_SUBJECT_TYPE_USER, "service_account": iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, "group": iamv1.SubjectType_SUBJECT_TYPE_GROUP, "system_class": iamv1.SubjectType_SUBJECT_TYPE_SYSTEM_CLASS}[request.SubjectType]
		require.True(t, ok)
		subjects = []*iamv1.Subject{{Type: kind, Id: request.SubjectId}}
	}
	require.Len(t, got.Subjects, len(subjects))
	for i, subject := range subjects {
		require.True(t, proto.Equal(subject, got.Subjects[i]), "canonical subject index %d", i)
	}
	legacy := map[iamv1.SubjectType]string{iamv1.SubjectType_SUBJECT_TYPE_USER: "user", iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT: "service_account", iamv1.SubjectType_SUBJECT_TYPE_GROUP: "group", iamv1.SubjectType_SUBJECT_TYPE_SYSTEM_CLASS: "system_class"}
	require.Equal(t, legacy[subjects[0].Type], got.SubjectType)
	require.Equal(t, subjects[0].Id, got.SubjectId)
	require.Equal(t, request.RoleId, got.RoleId)
	require.Equal(t, request.ScopeType, got.ScopeType)
	require.Equal(t, request.ScopeId, got.ScopeId)
	require.NotNil(t, request.Target)
	require.True(t, proto.Equal(request.Target, got.Target), "exact requested target")
	require.True(t, proto.Equal(request.ExpiresAt, got.ExpiresAt))
	require.Equal(t, request.DeletionProtection, got.DeletionProtection)
	require.True(t, maps.Equal(request.Labels, got.Labels), "exact protobuf labels map entries")
}

// recordGrantProjection записывает проекции привязок только данными до строгого
// утверждения равенства. Он не нормализует поля и не включает заголовки HTTP,
// удостоверения, ключи или токены. Только имена полей могут попасть в диагностику теста.
func (w *ridLifecycleWorld) recordGrantProjection(t *testing.T, response, got *iamv1.AccessBinding) {
	t.Helper()
	fields := response.ProtoReflect().Descriptor().Fields()
	changed := make([]string, 0)
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		left, right := proto.Clone(response), proto.Clone(got)
		lm, rm := left.ProtoReflect(), right.ProtoReflect()
		lm.SetUnknown(nil)
		rm.SetUnknown(nil)
		for j := 0; j < fields.Len(); j++ {
			if j != i {
				lm.Clear(fields.Get(j))
				rm.Clear(fields.Get(j))
			}
		}
		if !proto.Equal(left, right) {
			changed = append(changed, string(field.Name()))
		}
	}
	if string(response.ProtoReflect().GetUnknown()) != string(got.ProtoReflect().GetUnknown()) {
		changed = append(changed, "<unknown-fields>")
	}
	responseJSON, err := protojson.Marshal(response)
	require.NoError(t, err)
	getJSON, err := protojson.Marshal(got)
	require.NoError(t, err)
	raw, err := json.MarshalIndent(struct {
		OperationResponse json.RawMessage `json:"operation_response"`
		PublicGet         json.RawMessage `json:"public_get"`
		DifferentFields   []string        `json:"different_proto_fields"`
	}{responseJSON, getJSON, changed}, "", "  ")
	require.NoError(t, err)
	root, err := os.MkdirTemp(w.f.session.Root, "binding-projection-")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "observation.json"), raw, 0600))
	t.Logf("AccessBinding Operation/Get differing proto fields: %v", changed)
}

// primaryBindingMaterializedAt независимо реализует документированное публичное наблюдаемое значение
// MAX(updated_at) по членам ACTIVE с усечением до целых секунд.
// Это наблюдение только чтением настоящего PRIMARY фикстуры, а не выведенное из API
// ожидание. Строки PENDING_VERIFICATION не могут устанавливать материализацию.
func (w *ridLifecycleWorld) primaryBindingMaterializedAt(t *testing.T, ctx context.Context, id string) *timestamppb.Timestamp {
	t.Helper()
	var recovery bool
	var observed, created time.Time
	var latest *time.Time
	require.NoError(t, w.f.given.pool.QueryRow(ctx, `
		SELECT pg_is_in_recovery(), clock_timestamp(), b.created_at,
		       (SELECT MAX(m.updated_at) FROM kaname.access_binding_target_members m
		        WHERE m.binding_id=b.id AND m.verification_status='ACTIVE')
		FROM kaname.access_bindings b WHERE b.id=$1`, id).Scan(&recovery, &observed, &created, &latest))
	require.False(t, recovery, "materialization oracle must read PRIMARY")
	if latest == nil {
		return nil
	}
	require.False(t, latest.Before(created), "member materialization predates binding creation")
	require.False(t, latest.After(observed), "member materialization is in the PRIMARY clock's future")
	result := timestamppb.New(latest.Truncate(time.Second))
	require.NoError(t, result.CheckValid())
	return result
}
