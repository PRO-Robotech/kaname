// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmap_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

var (
	catalogAccountCreateCoordinate = catalogGrantVerb{"iam", "account", "create"}
	catalogProjectCreateCoordinate = catalogGrantVerb{"iam", "project", "create"}
)

func isCatalogResourceCreationDeclaration(d catalogGrantDeclaration) bool {
	return d.fullMethod == iamv1.AccountService_Create_FullMethodName || d.coordinate == catalogAccountCreateCoordinate ||
		d.fullMethod == iamv1.ProjectService_Create_FullMethodName || d.coordinate == catalogProjectCreateCoordinate
}

func validCatalogResourceCreationCheck(d catalogGrantDeclaration) bool {
	if !d.requiresCheck || d.effect != grantpolicy.ChangesHoldersAndTier ||
		d.direction != grantpolicy.ExpandsOrMixesAccess || d.withdrawalAuthority != grantpolicy.NoWithdrawalAuthority ||
		!validCatalogGrantCheckRoute(d) {
		return false
	}
	switch d.fullMethod {
	case iamv1.AccountService_Create_FullMethodName:
		return d.coordinate == catalogAccountCreateCoordinate && d.dispatchReason == "SELF_SERVICE"
	case iamv1.ProjectService_Create_FullMethodName:
		a := d.contract.Annotations
		if d.coordinate != catalogProjectCreateCoordinate || a.Permission != "iam.projects.create" ||
			a.RequiredRelation != "editor" || a.ScopeObjectType != "account" ||
			a.ScopeFromRequestField != "account_id" || a.ScopeObjectTypeFromRequest != "" {
			return false
		}
		for _, id := range []string{"acc00000000000000001", "acc00000000000000002"} {
			object, target, err := d.dispatch.Extract(&iamv1.CreateProjectRequest{AccountId: id})
			if err != nil || object != "account" || target != id {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func TestCatalogResourceCreationJoinsOwnCatalog(t *testing.T) {
	inventory := readCatalogGrantInventory(t)
	var otherOwner grantpolicy.CatalogDeclaration
	for _, owner := range project.GrantDeclarations() {
		if owner.FullMethod == iamv1.ProjectService_Update_FullMethodName {
			otherOwner = owner
			break
		}
	}
	otherRPC := catalogGrantDeclarationOf(t, inventory, otherOwner)
	require.True(t, validCatalogGrantCheckRoute(otherRPC))
	for _, tc := range []struct {
		method     string
		coordinate catalogGrantVerb
		owners     []grantpolicy.CatalogDeclaration
		wrongDoor  func(*catalogGrantDeclaration)
	}{
		{iamv1.AccountService_Create_FullMethodName, catalogAccountCreateCoordinate, account.GrantDeclarations(),
			func(d *catalogGrantDeclaration) { d.dispatchReason = "HANDLER_DECIDES" }},
		{iamv1.ProjectService_Create_FullMethodName, catalogProjectCreateCoordinate, project.GrantDeclarations(),
			func(d *catalogGrantDeclaration) {
				d.dispatch.Extract = func(any) (string, string, error) {
					return "account", "acc00000000000000001", nil
				}
			}},
	} {
		t.Run(tc.coordinate.String(), func(t *testing.T) {
			var owners []grantpolicy.CatalogDeclaration
			for _, owner := range tc.owners {
				if owner.FullMethod == tc.method {
					owners = append(owners, owner)
				}
			}
			require.Len(t, owners, 1)
			d := catalogGrantDeclarationOf(t, inventory, owners[0])
			require.Equal(t, tc.coordinate, d.coordinate)
			census := judgeCatalogGrantDeclarations([]catalogGrantVerb{tc.coordinate}, []catalogGrantDeclaration{d})
			require.Empty(t, census.findings)
			require.Equal(t, 1, census.changing)

			for _, change := range []struct {
				name string
				edit func(*catalogGrantDeclaration)
			}{
				{"другая координата", func(d *catalogGrantDeclaration) {
					d.coordinate.verb = "other"
					d.catalogCoordinate = d.coordinate
				}},
				{"другой RPC", func(d *catalogGrantDeclaration) {
					*d = otherRPC
					d.coordinate = tc.coordinate
					d.catalogCoordinate = tc.coordinate
				}},
				{"снята обязательность", func(d *catalogGrantDeclaration) {
					d.requiresCheck = false
					d.effect = grantpolicy.UnchangedAccess
					d.direction = grantpolicy.UnspecifiedDirection
				}},
				{"другой маршрут", tc.wrongDoor},
			} {
				t.Run(change.name, func(t *testing.T) {
					changed := d
					change.edit(&changed)
					census := judgeCatalogGrantDeclarations([]catalogGrantVerb{changed.coordinate}, []catalogGrantDeclaration{changed})
					require.Equal(t, []string{changed.coordinate.String() + ": " + invalidCatalogGrantCheckRoute}, census.findings)
				})
			}
		})
	}

	apply, ok := domain.GrantCapabilityApplyAccessLabel.RuleRef()
	require.True(t, ok)
	coordinate := catalogGrantVerb{apply.Module, apply.Resource, apply.Verb}
	require.Equal(t, catalogGrantVerb{"iam", "accessLabel", "apply"}, coordinate)
	require.Contains(t, inventory.manifestRows, coordinate)
	require.NotContains(t, inventory.rpcVerbs, coordinate)
}

// Проверяем имена вызовов в реализациях. Исполнение и порядок проверки
// относительно записи подтверждают тесты подписанных команд PostgreSQL.
func TestCatalogResourceCreationUsesCommonGrant(t *testing.T) {
	root := platformtree.Require(t)
	for _, tc := range []struct {
		file, receiver, function, pkg, call string
	}{
		{"internal/repo/kaname/pg/account_creation_grant.go", "accountCreationReview", "authorize", "grantpolicy", "RequireAccountCreationGrant"},
		{"internal/repo/kaname/pg/project_creation_grant.go", "projectCreationGrant", "authorize", "grantpolicy", "RequireProjectCreationGrant"},
		{"internal/grantpolicy/account_creation.go", "", "RequireAccountCreationGrant", "", "requireInitialObjectGrant"},
		{"internal/grantpolicy/project_creation.go", "", "RequireProjectCreationGrant", "", "requireInitialObjectGrant"},
	} {
		t.Run(tc.function+"/"+tc.call, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, tc.file), nil, parser.SkipObjectResolution)
			require.NoError(t, err)
			body := bindingCreateFunction(file, tc.receiver, tc.function)
			require.NotEmpty(t, body, "%s: %s", tc.file, tc.function)
			found := false
			ast.Inspect(&ast.BlockStmt{List: body}, func(node ast.Node) bool {
				if found {
					return false
				}
				if _, nested := node.(*ast.FuncLit); nested {
					return false
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					found = tc.pkg == "" && fn.Name == tc.call
				case *ast.SelectorExpr:
					pkg, ok := fn.X.(*ast.Ident)
					found = ok && pkg.Name == tc.pkg && fn.Sel.Name == tc.call
				}
				return !found
			})
			require.True(t, found, "%s: %s", tc.file, tc.call)
		})
	}
}
