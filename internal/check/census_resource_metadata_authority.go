// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	metadataApp = "internal/apps/kaname/api/resource_metadata/"
	metadataPG  = "internal/repo/kaname/pg/"
)

// CensusResourceMetadataQuestions связывает публичный обработчик с конкретным
// PostgreSQL-решателем. Недоказанный путь оставляет свидетельство пустым.
func CensusResourceMetadataQuestions(root string) (read, update string, err error) {
	source, err := os.OpenRoot(root)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = source.Close() }()
	return metadataAuthorizationProof(source.FS())
}

func censusAuthoritySources(source fs.FS, app string, pgFiles ...string) (map[string]*ast.File, error) {
	files := map[string]*ast.File{}
	for _, dir := range []string{"cmd/kaname/", app, metadataPG} {
		entries, err := fs.ReadDir(source, strings.TrimSuffix(dir, "/"))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			// В композиционном корне и пакете обработчика ищем также все записи
			// в поля. В PostgreSQL читаем файлы участвующих реализаций.
			if dir == metadataPG && !slices.Contains(pgFiles, name) {
				continue
			}
			path := dir + name
			body, err := fs.ReadFile(source, path)
			if err != nil {
				return nil, err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, body, parser.SkipObjectResolution)
			if err != nil {
				return nil, fmt.Errorf("разбор пути полномочий %s: %w", path, err)
			}
			if !directBooleanLiteralsUnshadowed(file) {
				return nil, nil
			}
			files[path] = file
		}
	}
	return files, nil
}

func metadataAuthorizationProof(source fs.FS) (read, update string, err error) {
	files, err := censusAuthoritySources(source, metadataApp, "resource_metadata.go", "account_decisions.go", "metadata_mutation_operation.go",
		"metadata_mutation_external.go", "metadata_mutation_writer.go",
		"resource_metadata_bindings.go", "metadata_mutation_mirror_measurement.go", "prepared_write.go", "writer_protocol.go")
	if err != nil || files == nil {
		return "", "", err
	}
	installer := routeMethod(files["cmd/kaname/resource_metadata_update.go"], "services", "wireResourceMetadataUpdate")
	if !metadataPublicRoute(files, installer) {
		return "", "", nil
	}
	if metadataReadQuestion(files) {
		read = "решатель: ResourceMetadataRepo проверяет v_get и читает зеркало в одном RR-снимке"
	}
	if metadataUpdateQuestion(files, installer) {
		update = "решатель: установленный MetadataMutationWriters проверяет v_update и Grant до записи зеркала"
	}
	return read, update, nil
}

func metadataPublicRoute(files map[string]*ast.File, installer *ast.FuncDecl) bool {
	mount := files["cmd/kaname/grpc_register.go"]
	public := routeFunction(mount, "registerPublicServices")
	wire := files["cmd/kaname/wiring.go"]
	build := routeFunction(wire, "buildServices")
	if mount == nil || wire == nil || build == nil || build.Body == nil || len(build.Body.List) == 0 ||
		!censusServingRoot(files["cmd/kaname/serve.go"], mount, "resourceMetadata") ||
		!childAuthorityImports(wire, map[string]string{"resourcemetadataapp": strings.TrimSuffix(metadataApp, "/"), "kanamepg": strings.TrimSuffix(metadataPG, "/")}) ||
		!routeFieldType(wire, "services", "resourceMetadata", childAuthorityModule+strings.TrimSuffix(metadataApp, "/"), "Handler") {
		return false
	}
	ret, ok := build.Body.List[len(build.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || !censusReturns(build.Body, func(result *ast.ReturnStmt) bool { return result == ret }) {
		return false
	}
	lit := routeReturnedLiteral(ret.Results[0], "services")
	if lit == nil {
		return false
	}
	var field ast.Node
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok && routeIdent(kv.Key, "resourceMetadata") {
			if childAuthorityText(kv.Value) != "resourcemetadataapp.NewHandler(kanamepg.NewResourceMetadataRepo(pool, rolePlans))" {
				return false
			}
			field = kv
		}
	}
	if field == nil || !uniqueAuthorityMount(files, "ResourceMetadataService") || !childAuthorityImports(mount, map[string]string{"iamv1": "pkg/api/kaname/cloud/iam/v1"}) ||
		!routeBindingUntouched(public, "svcs", "resourceMetadata") ||
		!childAuthorityStatements(public, `if svcs != nil && svcs.resourceMetadata != nil {
 iamv1.RegisterResourceMetadataServiceServer(srv, svcs.resourceMetadata)
}`) {
		return false
	}
	// WithUpdate переносит Reader из зарегистрированного обработчика даже
	// при изменении источника команды Update.
	withUpdate := routeMethod(files[metadataApp+"update.go"], "Handler", "WithUpdate")
	if !metadataWholeBody(withUpdate,
		`if h == nil || update == nil || !metadataUpdateCatalogReady(catalog) { return nil, errors.New("resource metadata update admission unavailable") }`,
		"next := *h", "next.update, next.updateCatalog = update, catalog", "return &next, nil") {
		return false
	}
	position := childAuthorityStatementIndex(installer, "handler, err := s.resourceMetadata.WithUpdate(command, catalog)",
		"if err != nil { return err }", "s.resourceMetadata = handler", "return nil")
	if position < 0 || routeLocalBindings(installer)["handler"] != 1 {
		return false
	}
	return metadataExclusiveFieldWrites(files, "cmd/kaname/", "resourceMetadata", field, installer.Body.List[position+2]) &&
		metadataExclusiveFieldWrites(files, metadataApp, "update", nil, withUpdate.Body.List[2]) &&
		metadataExclusiveFieldWrites(files, metadataApp, "updateCatalog", nil, withUpdate.Body.List[2])
}

func uniqueAuthorityMount(files map[string]*ast.File, service string) bool {
	var mounts, publicRoots int
	for path, file := range files {
		if !strings.HasPrefix(path, "cmd/kaname/") {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if node.Sel.Name == "Register"+service+"Server" || node.Sel.Name == service+"_ServiceDesc" {
					mounts++
				}
			case *ast.Ident:
				if node.Name == "registerPublicServices" {
					publicRoots++
				}
			}
			return true
		})
	}
	// Одно объявление общей регистрации и один вызов в runServe.
	return mounts == 1 && publicRoots == 2
}

// Проверяем все присваивания, в том числе вне выбранной функции сборки.
func metadataExclusiveFieldWrites(files map[string]*ast.File, dir, field string, initializer, allowedWrite ast.Node) bool {
	for path, file := range files {
		if !strings.HasPrefix(path, dir) {
			continue
		}
		if routeAny(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.KeyValueExpr:
				return routeIdent(node.Key, field) && node != initializer
			case *ast.AssignStmt:
				for _, lhs := range node.Lhs {
					if sel, ok := routeUnparen(lhs).(*ast.SelectorExpr); ok && sel.Sel.Name == field {
						return node != allowedWrite
					}
				}
			case *ast.UnaryExpr:
				if sel, ok := routeUnparen(node.X).(*ast.SelectorExpr); node.Op == token.AND && ok && sel.Sel.Name == field {
					return true
				}
			}
			return false
		}) {
			return false
		}
	}
	return true
}

func metadataWholeBody(fn *ast.FuncDecl, expected ...string) bool {
	return fn != nil && fn.Body != nil && len(fn.Body.List) == len(expected) && childAuthorityStatements(fn, expected...)
}

func metadataInstaller(files map[string]*ast.File, install *ast.FuncDecl) bool {
	return install != nil && childAuthorityImports(files["cmd/kaname/resource_metadata_update.go"], map[string]string{
		"resourcemetadataapp": strings.TrimSuffix(metadataApp, "/"), "iamv1": "pkg/api/kaname/cloud/iam/v1",
	}) && metadataWholeBody(install,
		"if writers == nil { return nil }",
		`fqn := strings.TrimPrefix(iamv1.ResourceMetadataService_Update_FullMethodName, "/")`,
		"entry, exists := catalog.LookupFQN(fqn)",
		`if !exists { return fmt.Errorf("в общем каталоге отсутствует %s", fqn) }`,
		`if entry.Permission != catalogderive.ExemptPermission || entry.ExemptReason != "HANDLER_DECIDES" || entry.RequiredRelation != "" || entry.ScopeFiltered {
 return fmt.Errorf("общий каталог не передаёт полный пообъектный допуск обработчику %s", fqn)
}`,
		"writer, err := writers.InstalledResourceMetadataUpdate(ctx)", "if err != nil { return err }",
		"command, err := resourcemetadataapp.NewUpdateUseCase(writer, ops)", "if err != nil { return err }",
		"handler, err := s.resourceMetadata.WithUpdate(command, catalog)", "if err != nil { return err }",
		"s.resourceMetadata = handler", "return nil")
}

// Решение Get опирается на общий SQL для Check и BatchCheck. При смене
// его текста нужно сверить вычисление владельца (включая рёбра проекта)
// и активность цели до выпуска нового свидетельства.
func metadataOwnerQuery(file *ast.File) bool {
	const reviewed = "078730a6559502247bdfdd98b71e371ab2b8acb917f6d8d1aece550c30f83c3a"
	if file == nil {
		return false
	}
	for _, decl := range file.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.CONST {
			continue
		}
		for _, spec := range d.Specs {
			v, ok := spec.(*ast.ValueSpec)
			if !ok || len(v.Names) != 1 || v.Names[0].Name != "decisionScopeRows" || len(v.Values) != 1 {
				continue
			}
			lit, ok := v.Values[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return false
			}
			query, err := strconv.Unquote(lit.Value)
			return err == nil && fmt.Sprintf("%x", sha256.Sum256([]byte(query))) == reviewed
		}
	}
	return false
}

func metadataReadQuestion(files map[string]*ast.File) bool {
	if !metadataOwnerQuery(files[metadataPG+"account_decisions.go"]) {
		return false
	}
	handler := files[metadataApp+"handler.go"]
	repo := files[metadataPG+"resource_metadata.go"]
	read := routeMethod(repo, "ResourceMetadataRepo", "ReadAuthorizedMirrorMetadata")
	if handler == nil || repo == nil || !metadataExclusiveFieldWrites(files, metadataApp, "reader", metadataReaderInitializer(files), nil) ||
		metadataReaderInitializer(files) == nil ||
		!childAuthorityImports(handler, map[string]string{"authzguard": "internal/authzguard"}) ||
		!metadataWholeBody(routeMethod(handler, "Handler", "Get"),
			"subject, ok := authzguard.PrincipalSubject(ctx)", "if !ok { return nil, authzguard.PermissionDenied() }",
			"metadata, err := h.reader.ReadAuthorizedMirrorMetadata(ctx, subject, req.GetResourceType(), req.GetResourceId())",
			"if err != nil { return nil, shared.MapRepoErrAt(ctx, err) }",
			`return &iamv1.ResourceMetadata{ResourceType: metadata.ResourceType, ResourceId: metadata.ResourceID, Labels: metadata.Labels, AccessLabels: metadata.AccessLabels}, nil`) ||
		!metadataWholeBody(routeFunction(repo, "NewResourceMetadataRepo"), "return &ResourceMetadataRepo{primary: primary, plans: plans}") ||
		!childAuthorityImports(repo, map[string]string{
			"authzguard": "internal/authzguard", "domain": "internal/domain",
			"authzcascade": "internal/authzcascade", "relverdict": metadataPG + "relverdict",
			"personmarks": metadataPG + "personmarks", "service": "internal/service",
			"resource_mirror": metadataPG + "resource_mirror",
			"authzsnapshot":   "internal/authzsnapshot", "granteffect": "internal/granteffect",
		}) || !metadataPGXImport(repo) {
		return false
	}
	query, publicationQuery, scopeQuery := false, false, false
	for _, decl := range repo.Decls {
		if childAuthoritySame(decl, `const externalMetadataGet = `+"\x60"+`
 SELECT r.object_type, statement_timestamp()
   FROM kaname.catalog_resource r
   JOIN kaname.catalog_verb v ON (v.module, v.resource) = (r.module, r.resource)
  WHERE r.dotted = $1 AND r.live AND r.module <> 'iam'
    AND v.live AND v.per_object AND v.verb = 'get'`+"\x60") {
			query = true
		}
		if childAuthoritySame(decl, `const externalMetadataScope = `+"\x60"+`
	SELECT scopes.active, scopes.account_id, m.object_id IS NOT NULL,
	       coalesce(m.parent_project_id, '') = '' OR EXISTS (
	           SELECT FROM kaname.projects p WHERE p.id = m.parent_project_id AND p.account_id = m.parent_account_id
	       )
	FROM (`+"\x60 + decisionScopeRows + \x60"+`) scopes
	LEFT JOIN kaname.resource_mirror m ON m.object_type = $4 AND m.object_id = $5`+"\x60") {
			scopeQuery = true
		}
		if childAuthoritySame(decl, `const externalMetadataPublication = `+"\x60"+`
	SELECT EXISTS (
		SELECT 1
		FROM (
			SELECT revision, digest, catalog_id
			FROM ONLY kaname.publication_model_revision ORDER BY revision DESC LIMIT 1
		) head
		CROSS JOIN ONLY kaname.authority_semantic_identity identity
		WHERE NOT pg_is_in_recovery()
		  AND head.revision = $1 AND head.digest = $2 AND head.catalog_id = $3
		  AND identity.singleton AND identity.phase = 'active' AND identity.protocol_version = 1
		  AND 'sha256:' || identity.model_id = head.digest AND identity.catalog_id = head.catalog_id
		  AND identity.projector_version = $4
	)`+"\x60") {
			publicationQuery = true
		}
	}
	if !query || !publicationQuery || !scopeQuery || !childAuthoritySingleResult(read, "out", nil) {
		return false
	}
	bindings := routeLocalBindings(read)
	begin := childAuthorityStatementIndex(read, "tx, err := r.primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})",
		`if err != nil { return out, fmt.Errorf("%w: открыть снимок метаданных: %w", iamerr.ErrUnavailable, err) }`)
	pin := childAuthorityStatementIndex(read, "plans := r.plans", `if snapshot, pinned := authzsnapshot.FromContext(ctx); pinned {
		var confirmed bool
		err := tx.QueryRow(ctx, externalMetadataPublication,
			snapshot.Revision, snapshot.Digest, snapshot.CatalogID, granteffect.ProjectorVersion).Scan(&confirmed)
		if err != nil {
			return out, fmt.Errorf("%w: сверить редакцию метаданных: %w", iamerr.ErrUnavailable, err)
		}
		if !confirmed {
			return out, iamerr.ErrUnavailable
		}
		plans = snapshot.Plans
	}`)
	question := childAuthorityStatementIndex(read,
		"var modelType string", "var decisionAt time.Time",
		"err = tx.QueryRow(ctx, externalMetadataGet, dottedType).Scan(&modelType, &decisionAt)",
		"if errors.Is(err, pgx.ErrNoRows) || grantcapability.IsInternalObjectType(modelType) { return out, iamerr.ErrPermissionDenied }",
		`if err != nil { return out, fmt.Errorf("%w: прочитать тип и действие метаданных: %w", iamerr.ErrUnavailable, err) }`,
		`const relation = "v_get"`, "if !plans.Declares(modelType, relation) { return out, iamerr.ErrUnavailable }",
		"login, loginOK, err := authzguard.ResolveReadLogin(ctx, primaryDecisionReader{tx: tx})",
		`if err != nil { return out, fmt.Errorf("%w: подтвердить область входа метаданных: %w", iamerr.ErrUnavailable, err) }`,
		"if !loginOK || login.Subject != subject { return out, iamerr.ErrPermissionDenied }",
		"var active, mirrorFound, coordinatesMatch bool", "var owner domain.AccountID",
		`err = tx.QueryRow(ctx, externalMetadataScope, []string{modelType}, []string{objectID},
			domain.ClusterSingletonID, dottedType, objectID).Scan(&active, &owner, &mirrorFound, &coordinatesMatch)`,
		`if err != nil { return out, fmt.Errorf("%w: проверить владельца метаданных: %w", iamerr.ErrUnavailable, err) }`,
		`if !mirrorFound || !coordinatesMatch {
			if login.Account != "" { return out, iamerr.ErrPermissionDenied }
		} else if !active || !login.Allows(owner) {
			return out, iamerr.ErrPermissionDenied
		}`,
		"verdict := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, plans, decisionAt), personmarks.NewTransaction(tx))",
		`checker := service.NewAuthorizeService(service.AuthorizeServiceConfig{
 Relations: verdict, ClusterAdminChecker: verdict, Now: func() time.Time { return decisionAt },
})`,
		`result, err := checker.CheckRelation(ctx, service.CheckRelationRequest{Subject: subject, Relation: relation, Object: modelType + ":" + objectID})`,
		`if err != nil { return out, fmt.Errorf("%w: проверить чтение метаданных: %w", iamerr.ErrUnavailable, err) }`,
		"if !result.Allowed { return out, iamerr.ErrPermissionDenied }",
		"if !mirrorFound { return out, iamerr.ErrNotFound }",
		"if !coordinatesMatch { return out, iamerr.ErrUnavailable }",
		"row, found, err := resource_mirror.GetByObject(ctx, tx, dottedType, objectID)")
	return begin >= 0 && pin > begin && question > pin &&
		bindings["plans"] == 2 && bindings["snapshot"] == 1 && bindings["externalMetadataPublication"] == 0 &&
		bindings["ctx"] == 1 && bindings["subject"] == 1 && bindings["tx"] == 1 &&
		bindings["dottedType"] == 1 && bindings["objectID"] == 1 && bindings["externalMetadataGet"] == 0 &&
		bindings["externalMetadataScope"] == 0 && bindings["primaryDecisionReader"] == 0 &&
		bindings["login"] == 1 && bindings["owner"] == 1 && bindings["mirrorFound"] == 1 &&
		bindings["coordinatesMatch"] == 1 && bindings["active"] == 1 &&
		bindings["row"] == 1 && bindings["out"] == 1 &&
		childAuthoritySame(read.Body.List[len(read.Body.List)-1], `return domain.ResourceMetadata{
 ResourceType: row.ObjectType, ResourceID: row.ObjectID, Labels: row.Labels, AccessLabels: row.AccessLabels,
}, nil`)
}

func metadataPGXImport(file *ast.File) bool {
	for _, spec := range file.Imports {
		// Последний компонент /v5 является версией. Имя пакета — pgx.
		if spec.Path.Value == `"github.com/jackc/pgx/v5"` && (spec.Name == nil || spec.Name.Name == "pgx") {
			return routeAliasUnshadowed(file, "pgx")
		}
	}
	return false
}

func metadataUpdateQuestion(files map[string]*ast.File, installer *ast.FuncDecl) bool {
	return metadataInstaller(files, installer) && metadataStartupWriters(files) && metadataUpdateDispatch(files) && metadataWriterQuestion(files)
}

func metadataStartupWriters(files map[string]*ast.File) bool {
	server := files["cmd/kaname/serve.go"]
	serve := routeFunction(server, "runServe")
	setup := childAuthorityStatementIndex(serve, "var metadataWriters resourceMetadataUpdateInstaller",
		"if stagedMetadataWriters != nil { metadataWriters = stagedMetadataWriters }")
	wire := -1
	for i, stmt := range serve.Body.List {
		if branch, ok := stmt.(*ast.IfStmt); ok &&
			childAuthoritySame(branch.Init, "err := svcs.wireResourceMetadataUpdate(ctx, permRegistry, metadataWriters, opsRepo)") &&
			childAuthorityText(branch.Cond) == "err != nil" {
			wire = i
			break
		}
	}
	mount := childAuthorityStatementIndex(serve, "registerPublicServices(publicAdmission.Registrar(grpcSrv), svcs, publicOperations)")
	full := routeStartupBranch(serve, "fullStartup != nil",
		"participants, composeErr := wireFullStartupServices(ctx, fullStartup, kanameRepo, svcs, pool, roleDependencies...)",
		`if composeErr != nil { return startupFailureAt(fmt.Errorf("authority-protocol full public composition: %w", composeErr)) }`,
		"admissionParticipant = participants.admission",
		"resourceObjectParticipant = participants.objects",
		"groupObjectParticipant, bindingStageParticipant = participants.groups, participants.bindings",
		"if publication != nil { metadataWriters = publication.writers } else if participants.metadata != nil { metadataWriters = participants.metadata }")
	if setup < 0 || wire <= setup || mount <= wire || full == nil ||
		full.Pos() <= serve.Body.List[setup].Pos() || full.End() >= serve.Body.List[wire].Pos() ||
		!childAuthorityImports(server, map[string]string{"kanamepg": strings.TrimSuffix(metadataPG, "/")}) {
		return false
	}
	bindings := routeLocalBindings(serve)
	if bindings["wireFullStartupServices"] != 0 || bindings["metadataWriters"] != 4 || bindings["stagedMetadataWriters"] != 2 ||
		!childAuthorityStatements(serve, "var stagedMetadataWriters *kanamepg.MetadataMutationWriters") {
		return false
	}
	published := files["cmd/kaname/catalog_publication_crud_writers.go"]
	generation := files["cmd/kaname/catalog_publication_runner.go"]
	fullStartup := files["cmd/kaname/full_startup.go"]
	profile := files["cmd/kaname/published_startup.go"]
	return routeFieldType(fullStartup, "fullStartupParticipants", "metadata", childAuthorityModule+strings.TrimSuffix(metadataPG, "/"), "MetadataMutationWriters") &&
		routeFieldType(profile, "publishedStartupProfile", "writers", "", "publishedWriterGenerations") &&
		routeFieldType(generation, "publishedWriterGeneration", "metadata", childAuthorityModule+strings.TrimSuffix(metadataPG, "/"), "MetadataMutationWriters") &&
		metadataWholeBody(routeMethod(published, "publishedWriterGenerations", "InstalledResourceMetadataUpdate"),
			"pinned, generation, err := r.resolve(ctx)", "if err != nil { return nil, err }",
			"if _, err := generation.metadata.InstalledResourceMetadataUpdate(pinned); err != nil { return nil, err }",
			"return r, nil") &&
		metadataWholeBody(routeMethod(published, "publishedWriterGenerations", "UpdateResourceMetadata"),
			"pinned, generation, err := r.resolve(ctx)", "if err != nil { return nil, err }",
			"writer, err := generation.metadata.InstalledResourceMetadataUpdate(pinned)", "if err != nil { return nil, err }",
			"return writer.UpdateResourceMetadata(pinned, root, labels, access, mask, pending)")
}

func metadataUpdateDispatch(files map[string]*ast.File) bool {
	file := files[metadataApp+"update.go"]
	use := files[metadataApp+"update_usecase.go"]
	dispatch := routeMethod(file, "Handler", "Update")
	execute := routeMethod(use, "updateUseCase", "Execute")
	if file == nil || use == nil ||
		!childAuthorityImports(file, map[string]string{"authzguard": "internal/authzguard", "iamv1": "pkg/api/kaname/cloud/iam/v1"}) ||
		!childAuthorityImports(use, map[string]string{"authzguard": "internal/authzguard", "kaname": "internal/repo/kaname"}) ||
		routeImport(use, "operations") != "github.com/PRO-Robotech/corelib/operations" || !routeAliasUnshadowed(use, "operations") ||
		!metadataWholeBody(routeFunction(use, "NewUpdateUseCase"),
			"if writer == nil || ops == nil { return nil, kaname.ErrSemanticIdentityUnavailable }", "return &updateUseCase{writer, ops}, nil") ||
		!routeFieldType(use, "updateUseCase", "writer", childAuthorityModule+"internal/repo/kaname", "ResourceMetadataUpdateWriter") ||
		!metadataWholeBody(routeFunction(file, "metadataUpdateCatalogReady"), "if catalog == nil { return false }",
			`fqn := strings.TrimPrefix(iamv1.ResourceMetadataService_Update_FullMethodName, "/")`,
			"return catalog.RequiredACRMin(fqn) == metadataUpdateRequiredACR") ||
		!metadataWholeBody(dispatch,
			"if _, ok := authzguard.PrincipalSubject(ctx); !ok { return nil, authzguard.PermissionDenied() }",
			"if h.update == nil || !metadataUpdateCatalogReady(h.updateCatalog) { return nil, status.Error(codes.Unavailable, shared.UnavailableMessage) }",
			"labels, access, mask, err := parseMetadataPatch(req.GetPatch())", "if err != nil { return nil, shared.MapRepoErrAt(ctx, err) }",
			"op, err := h.update.Execute(ctx, UpdateInput{ResourceType: req.GetResourceType(), ResourceID: req.GetResourceId(), Labels: labels, AccessLabels: access, UpdateMask: mask})",
			"if err != nil { return nil, shared.MapRepoErrAt(ctx, err) }", `if op == nil { return nil, status.Error(codes.Internal, "internal error") }`,
			"return shared.OperationToProto(op), nil") {
		return false
	}
	// Субъект, ключ мутации и запись pending происходят до передачи writer.
	admission := childAuthorityStatementIndex(execute,
		"p, err := authzguard.RequirePublicPrincipalACR(ctx, metadataUpdateRequiredACR)", "if err != nil { return nil, err }",
		"ctx = operations.WithPrincipal(ctx, p)", "root := domain.ResourceRef{Type: in.ResourceType, ID: in.ResourceID}")
	mutation := childAuthorityStatementIndex(execute,
		"pending.ResourceID = key", "if err = u.ops.Create(ctx, pending); err != nil { return nil, shared.MapRepoErrAt(ctx, err) }",
		"op, err := u.writer.UpdateResourceMetadata(ctx, root, in.Labels, in.AccessLabels, in.UpdateMask, pending)",
		"if err == nil { return metadataOperationResult(op, pending, root) }")
	if admission != 0 || mutation <= admission || !routeBindingUntouched(execute, "u", "writer") ||
		!routeBindingUntouched(execute, "u", "ops") || !metadataUpdateResults(use, execute, mutation) {
		return false
	}
	bindings := routeLocalBindings(execute)
	return bindings["ctx"] == 2 && bindings["root"] == 1 && bindings["pending"] == 1 &&
		bindings["p"] == 1 && bindings["op"] == 1 && bindings["stored"] == 1 &&
		metadataExclusiveFieldWrites(files, metadataApp, "writer", nil, nil)
}

// Оба успешных пути должны подтверждать завершённую операцию. После ошибки
// writer допустимо свериться с хранилищем только по ID и проверенному владельцу.
func metadataUpdateResults(file *ast.File, execute *ast.FuncDecl, mutation int) bool {
	writerResult := execute.Body.List[mutation+3].(*ast.IfStmt).Body.List[0]
	reconcile := childAuthorityStatementIndex(execute,
		"cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)",
		"markErr := u.ops.MarkError(cleanup, pending.ID, status.Convert(cause).Proto())",
		"cancel()", "if markErr == nil { return nil, cause }",
		"read, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)", "defer cancel()",
		"stored, readErr := u.ops.GetOwned(read, pending.ID, operations.OwnerFromPrincipal(p))",
		"if readErr != nil { return nil, unconfirmedOperation(pending.ID) }",
		"return metadataOperationResult(stored, pending, root)")
	if reconcile <= mutation+3 || reconcile+9 != len(execute.Body.List) {
		return false
	}
	ownedResult := execute.Body.List[reconcile+8]
	return censusReturns(execute.Body, func(ret *ast.ReturnStmt) bool {
		return ret == writerResult || ret == ownedResult || censusErrorReturn(ret, "nil")
	}) && routeLocalBindings(execute)["metadataOperationResult"] == 0 &&
		metadataWholeBody(routeFunction(file, "metadataOperationResult"),
			"if op == nil || op.ID != pending.ID || !op.Done || op.Principal.Type != pending.Principal.Type || op.Principal.ID != pending.Principal.ID || !proto.Equal(op.Metadata, pending.Metadata) { return nil, unconfirmedOperation(pending.ID) }",
			"if op.Error != nil { if op.Error.Code == int32(codes.OK) || op.Response != nil { return nil, unconfirmedOperation(pending.ID) }; return nil, status.ErrorProto(op.Error) }",
			"var state iamv1.ResourceMetadata",
			"if op.Response == nil || op.Response.UnmarshalTo(&state) != nil || state.GetResourceType() != root.Type || state.GetResourceId() != root.ID { return nil, unconfirmedOperation(pending.ID) }",
			"return op, nil")
}

func metadataReaderInitializer(files map[string]*ast.File) ast.Node {
	handler := routeFunction(files[metadataApp+"handler.go"], "NewHandler")
	if !metadataWholeBody(handler, "return &Handler{reader: reader}") {
		return nil
	}
	return routeReturnedLiteral(handler.Body.List[0].(*ast.ReturnStmt).Results[0], "Handler").Elts[0]
}

func metadataWriterQuestion(files map[string]*ast.File) bool {
	file := files[metadataPG+"metadata_mutation_operation.go"]
	installed := routeMethod(file, "MetadataMutationWriters", "InstalledResourceMetadataUpdate")
	update := routeMethod(file, "installedMirrorMetadataWriter", "UpdateResourceMetadata")
	if file == nil || !childAuthorityImports(file, map[string]string{"authzguard": "internal/authzguard", "kaname": "internal/repo/kaname"}) ||
		!routeFieldType(file, "installedMirrorMetadataWriter", "factory", "", "MetadataMutationWriters") ||
		!metadataWholeBody(installed,
			"if p == nil || p.policy == nil || p.policy.repo == nil || p.policy.repo.master == nil { return nil, kaname.ErrSemanticIdentityUnavailable }",
			"var ready bool",
			`err := p.policy.repo.master.QueryRow(ctx, `+"`"+`SELECT kaname.authority_metadata_mirror_update_ready_v1($1)`+"`"+`, mirrorMetadataUpdateABI).Scan(&ready)`,
			"if err != nil || !ready { return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err) }",
			"return &installedMirrorMetadataWriter{p}, nil") ||
		!childAuthoritySingleResult(update, "nil", nil) ||
		childAuthorityStatementIndex(update, "principal, verified := authzguard.VerifiedPublicPrincipal(ctx)",
			"if !verified || principal.Type != pending.Principal.Type || principal.ID != pending.Principal.ID { return nil, iamerr.ErrPermissionDenied }",
			"actor := domain.Subject{Type: domain.SubjectType(principal.Type), ID: domain.SubjectID(principal.ID)}") != 0 ||
		!childAuthorityStatements(update, "op := &mirrorMetadataOperation{pending: pending}",
			"request := mirrorMetadataRequest(root, labels, access, mask)", "request.operation = op",
			"if _, err := w.factory.writeMirrorMetadata(ctx, request, actor); err != nil { return nil, err }", "return &op.finished, nil") ||
		!routeBindingUntouched(update, "w", "factory") {
		return false
	}
	bindings := routeLocalBindings(update)
	if bindings["ctx"] != 1 || bindings["actor"] != 1 || bindings["root"] != 1 {
		return false
	}
	body := files[metadataPG+"metadata_mutation_external.go"]
	write := routeMethod(body, "MetadataMutationWriters", "writeMirrorMetadata")
	request := routeFunction(body, "mirrorMetadataRequest")
	if write == nil || request == nil || request.Body == nil || len(request.Body.List) == 0 ||
		!childAuthoritySame(request.Body.List[len(request.Body.List)-1], `return metadataMutation{kind: root.Type, table: "resource_mirror", id: root.ID, mode: mode, labels: maps.Clone(labels), accessLabels: maps.Clone(accessLabels), mask: fields}`) ||
		!metadataPreparedMirrorWrite(write) ||
		!metadataPreparedExecutor(files[metadataPG+"writer_protocol.go"], files[metadataPG+"prepared_write.go"]) {
		return false
	}
	file = files[metadataPG+"metadata_mutation_writer.go"]
	gate := routeMethod(file, "MetadataMutationWriters", "finalizeMetadataAuthorization")
	open := routeMethod(file, "MetadataMutationWriters", "openMetadataTx")
	stage := routeMethod(file, "MetadataMutationWriters", "stage")
	return metadataGrantIdentity(files, gate) && childAuthorityStatements(stage,
		"s.grant, err = captureMetadataGrant(ctx, tx, p.policy.bundle, request, scope, rootRows, s.old, patch.Labels, patch.AccessLabels)",
		"if err != nil { return nil, err }") &&
		metadataPreparedMirrorGate(open) && childAuthoritySingleResult(gate, "nil", nil) &&
		childAuthorityStatements(gate, "actor := s.plan.request.actor", "semantic := newSemanticAuthorityWriter(w, p.policy.bundle)",
			`relation := "v_update"`, `if s.request.table == "users" { relation = "record_writer" }`,
			`allowed, err := semantic.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), relation, s.request.typ+":"+s.request.id)`,
			"if err != nil { return nil, err }", `if !allowed { return nil, iamerr.Wrapf(iamerr.ErrPermissionDenied, "Metadata update authority denied") }`,
			`if s.grant != nil {
 var err error
 if s.mirrorProof != nil { err = s.mirrorProof.authorize(ctx, s.grant, semantic, actor) } else { err = s.grant.authorize(ctx, semantic, actor) }
 if err != nil { return nil, err }
}`, "if err := ctx.Err(); err != nil { return nil, err }", "return semantic, nil")
}

func metadataGrantIdentity(files map[string]*ast.File, gate *ast.FuncDecl) bool {
	// У внешнего зеркала захваченный Grant обязателен, принадлежит тому же
	// объекту и подтверждённому бюджету. Затем проходят повторная сверка и
	// проверка гранта, включая профиль с измерениями.
	if childAuthorityStatementIndex(gate,
		`if s.request.table == "resource_mirror" { if err := s.checkMirrorGrantIdentity(); err != nil { return nil, err } }`,
		`if s.grant != nil {
 if err := s.grant.recheck(ctx, w); err != nil { return nil, err }
 if err := s.grant.verifyProjections(ctx, newSemanticAuthorityWriter(w, p.policy.bundle)); err != nil { return nil, err }
}`) != 0 {
		return false
	}
	bindings := files[metadataPG+"resource_metadata_bindings.go"]
	grant := routeMethod(bindings, "metadataGrantCapture", "authorizeWithStats")
	measurement := files[metadataPG+"metadata_mutation_mirror_measurement.go"]
	measured := routeMethod(measurement, "mirrorMetadataProofAttempt", "authorize")
	return metadataWholeBody(routeMethod(bindings, "metadataStage", "checkMirrorGrantIdentity"), "g := s.grant",
		`if g == nil || g.source == nil || g.source.lifetime == nil || !g.source.sealed ||
 s.plan == nil || s.plan.nativeBudget == nil || g.source.budget != s.plan.nativeBudget ||
 s.request.catalogType() == "" || g.root != s.request.catalogRef() || s.mirrorAccount == "" || (len(g.accounts) != 1 || g.accounts[0] != s.mirrorAccount) ||
 g.before.CatalogType != g.root.Type || g.after.CatalogType != g.root.Type ||
 g.before.Type != s.request.typ || g.after.Type != s.request.typ || g.before.ID != s.request.id || g.after.ID != s.request.id {
 return kaname.ErrSourceUnconfirmed
}`, "return nil") &&
		metadataWholeBody(routeMethod(bindings, "metadataGrantCapture", "authorize"), "return c.authorizeWithStats(ctx, w, actor, nil)") &&
		metadataLastErrorReturn(grant, "return grantpolicy.RequireMetadataGrantWithStats(ctx, w, actor, c.before, c.after, bindings, stats)") &&
		metadataLastErrorReturn(measured, "return err") && routeLocalBindings(measured)["err"] == 1 &&
		childAuthorityStatements(measured, "err := grant.authorizeWithStats(ctx, writer, actor, &a.counts)")
}

func metadataLastErrorReturn(fn *ast.FuncDecl, required string) bool {
	if fn == nil || fn.Body == nil || len(fn.Body.List) == 0 {
		return false
	}
	last := fn.Body.List[len(fn.Body.List)-1]
	return childAuthoritySame(last, required) && censusReturns(fn.Body, func(ret *ast.ReturnStmt) bool {
		return ret == last || len(ret.Results) == 1 && !routeIdent(ret.Results[0], "nil")
	})
}

func metadataPreparedMirrorWrite(write *ast.FuncDecl) bool {
	if !childAuthoritySingleResult(write, "domain.ResourceMetadata{}", nil) || routeLocalBindings(write)["executePreparedAttempts"] != 0 {
		return false
	}
	// Принимаем исполнение верхнего уровня. Успешный результат проходит только
	// через подготовленный writer и подтверждённую транзакцию.
	for i, statement := range write.Body.List {
		assign, ok := statement.(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || !routeIdent(assign.Lhs[0], "err") || len(assign.Rhs) != 1 {
			continue
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || !routeIdent(call.Fun, "executePreparedAttempts") || len(call.Args) != 3 || !routeIdent(call.Args[0], "ctx") {
			continue
		}
		open, hasOpen := call.Args[1].(*ast.FuncLit)
		action, hasAction := call.Args[2].(*ast.FuncLit)
		return hasOpen && metadataWholeBody(&ast.FuncDecl{Body: open.Body},
			"var proof *mirrorMetadataProofAttempt",
			"if measurement != nil { proof = measurement.beginAttempt(preparedAdministrativeReadBudget(ctx), mirrorWork) }",
			"return p.openMetadataTx(ctx, request, actor, &mirrorWork, proof)") &&
			hasAction && metadataGuardedApply(action.Body) &&
			i+1 < len(write.Body.List) && childAuthoritySame(write.Body.List[i+1], `if err != nil {
 if measurement != nil && errors.Is(err, kaname.ErrSourceReadLimit) {
  measurement.logBudgetRefused(ctx, request.operation.pending.ID, mirrorWork, preparedCleanupFailed(err))
 }
 return domain.ResourceMetadata{}, err
}`)
	}
	return false
}

func metadataGuardedApply(body *ast.BlockStmt) bool {
	return metadataWholeBody(&ast.FuncDecl{Body: body}, "command := tx.protected",
		"if command == nil || command.root != root || len(command.mirrorOld) == 0 { return kaname.ErrSourceUnconfirmed }",
		"if _, err := command.ordinaryMask(request); err != nil { return err }",
		"var actual domain.ResourceMetadata",
		`err := tx.tx.QueryRow(ctx, `+"\x60"+`WITH applied AS MATERIALIZED (
 SELECT kaname.authority_metadata_mirror_apply_v1($1,$2) AS obj
)
SELECT obj->>'object_type',obj->>'object_id',obj->'labels',obj->'access_labels'
 FROM applied WHERE obj=($3::jsonb || $4::jsonb)
 AND obj->>'object_type'=$1 AND obj->>'object_id'=$2 AND (NOT $5::boolean OR obj=$3::jsonb)`+"\x60"+`,
 root.Type, root.ID, command.mirrorOld, command.patch, len(tx.changed) == 0).
 Scan(&actual.ResourceType, &actual.ResourceID, &actual.Labels, &actual.AccessLabels)`,
		"if errors.Is(err, pgx.ErrNoRows) { return kaname.ErrSourceUnconfirmed }",
		"if err != nil { return mapProtectedMetadataErr(err) }",
		"if request.operation != nil { if err := request.operation.finish(ctx, tx.tx, tx.mirrorAccount, actual); err != nil { return err } }",
		"result = actual", "return nil")
}

// Проверяем исполнение обоих callback и фиксацию той же транзакции до успеха.
func metadataPreparedExecutor(protocol, prepared *ast.File) bool {
	write := routeFunction(prepared, "executePreparedAttempts")
	execute := routeFunction(prepared, "runPreparedAttempts")
	const signature = "func[T preparedTransaction](ctx context.Context, open func(context.Context) (T, error), action func(context.Context, T) error"
	if protocol == nil || execute == nil || execute.Body == nil ||
		!metadataWholeBody(write, "return runPreparedAttempts(ctx, open, action, true)") ||
		childAuthorityText(write.Type) != signature+") error" ||
		childAuthorityText(execute.Type) != signature+", commit bool) error" ||
		routeImport(prepared, "context") != "context" || !routeAliasUnshadowed(prepared, "context") ||
		!metadataPGXImport(prepared) ||
		!metadataWholeBody(routeFunction(prepared, "preparedEntryFailure"),
			"if cleanup == nil || cleanup == pgx.ErrTxClosed { return cause }",
			"return &preparedCleanupFailure{cause, cleanup}") ||
		!metadataWholeBody(routeMethod(prepared, "preparedCleanupFailure", "Unwrap"), "return []error{e.cause, e.cleanup}") {
		return false
	}
	bindings := routeLocalBindings(execute)
	if bindings["open"] != 1 || bindings["action"] != 1 || bindings["ctx"] != 1 || bindings["preparedCtx"] != 2 ||
		bindings["attemptCtx"] != 3 || bindings["last"] != 2 || bindings["commit"] != 1 {
		return false
	}
	// Передача адреса флага или контекста допускает изменение без прямого присваивания.
	if routeAny(execute.Body, func(n ast.Node) bool {
		ref, ok := n.(*ast.UnaryExpr)
		return ok && ref.Op == token.AND && (routeAddressOfBinding(ref.X, "commit") || routeAddressOfBinding(ref.X, "ctx") ||
			routeAddressOfBinding(ref.X, "preparedCtx") || routeAddressOfBinding(ref.X, "attemptCtx"))
	}) {
		return false
	}
	preparedAt := childAuthorityStatementIndex(execute,
		"preparedCtx := context.WithValue(ctx, preparedSingleEntryKey{}, true)",
		"preparedCtx = context.WithValue(preparedCtx, preparedReadBudgetKey{}, &relverdict.AdministrativeReadBudget{})",
		"var last error")
	if preparedAt < 0 {
		return false
	}
	for loopAt, stmt := range execute.Body.List {
		loop, ok := stmt.(*ast.ForStmt)
		if loopAt != preparedAt+3 || !ok || childAuthorityText(loop.Cond) != "attempt < authorityEntryAttempts" || !directPositiveLoop(protocol, execute, loop) {
			continue
		}
		attemptAt := childAuthorityStatementIndex(&ast.FuncDecl{Body: loop.Body},
			"attemptCtx := preparedCtx",
			"if policyPopulationChanged(last) { attemptCtx = context.WithValue(attemptCtx, preparedPolicyPopulationRetryKey{}, true) }",
			"if withdrawalSnapshotChanged(last) { attemptCtx = context.WithValue(attemptCtx, preparedWithdrawalSnapshotRetryKey{}, true) }",
			"commitStarted := false")
		if attemptAt < 0 {
			return false
		}
		for i, stmt := range loop.Body.List {
			assign, ok := stmt.(*ast.AssignStmt)
			if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || !routeIdent(assign.Lhs[0], "last") || len(assign.Rhs) != 1 {
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 0 {
				return false
			}
			attempt, ok := call.Fun.(*ast.FuncLit)
			if !ok || i != attemptAt+4 || i+1 >= len(loop.Body.List) ||
				!childAuthoritySame(loop.Body.List[i+1], "if last == nil { return nil }") || !metadataPreparedAttempt(attempt) {
				return false
			}
			success := loop.Body.List[i+1].(*ast.IfStmt).Body.List[0]
			return censusReturns(execute.Body, func(ret *ast.ReturnStmt) bool {
				return ret == success || len(ret.Results) == 1 && !routeIdent(ret.Results[0], "nil")
			})
		}
	}
	return false
}

func metadataPreparedAttempt(attempt *ast.FuncLit) bool {
	if !censusNamedResults(attempt.Type, "err") || !routeIdent(attempt.Type.Results.List[0].Type, "error") {
		return false
	}
	body := attempt.Body
	fn := &ast.FuncDecl{Body: body}
	begin := childAuthorityStatementIndex(fn, "tx, err := open(attemptCtx)", `if err != nil {
 if !preparedNil(tx) {
  cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
  defer cancel()
  return preparedEntryFailure(err, tx.Rollback(cleanup))
 }
 return err
}`, "if preparedNil(tx) { return kaname.ErrInvalidAuthorityFencePlan }", "committed := false", `defer func() {
 if committed { return }
 cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
 defer cancel()
 err = preparedEntryFailure(err, tx.Rollback(cleanup))
}()`, "if err = ctx.Err(); err != nil { return err }")
	commitAt := childAuthorityStatementIndex(fn, "if err = action(attemptCtx, tx); err != nil { return err }",
		"if err = ctx.Err(); err != nil { return err }", "if !commit { return nil }", "commitStarted = true",
		"if err = tx.Commit(attemptCtx); err != nil { return err }", "committed = true", "return nil")
	// Смежные блоки исчерпывают тело: один defer владеет откатом и
	// сохраняет ошибку попытки в именованном результате.
	if begin != 0 || commitAt != 6 || commitAt+7 != len(body.List) || routeLocalBindings(body)["tx"] != 1 {
		return false
	}
	// Вход записи передаёт неизменяемый true. Этот выход доступен только
	// вызывающему, который запросил откат общей попытки.
	rollbackOnly := body.List[commitAt+2].(*ast.IfStmt).Body.List[0]
	last := body.List[len(body.List)-1]
	return censusReturns(body, func(ret *ast.ReturnStmt) bool {
		return ret == last || ret == rollbackOnly || len(ret.Results) == 1 && !routeIdent(ret.Results[0], "nil")
	})
}

func metadataPreparedMirrorGate(open *ast.FuncDecl) bool {
	if open == nil || open.Body == nil {
		return false
	}
	// Единственный положительный выход из открытия writer находится внутри
	// ветки, чьё условие — успешное завершение авторизации и проверок apply.
	var allowed *ast.ReturnStmt
	for _, statement := range open.Body.List {
		loop, ok := statement.(*ast.ForStmt)
		if !ok {
			continue
		}
		loopBody := &ast.FuncDecl{Body: loop.Body}
		if !childAuthorityStatements(loopBody,
			"snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})",
			"if err != nil { return nil, err }",
			"stage, err := p.stage(ctx, snapshot, request, actor, patch)") {
			continue
		}
		branch := routeStartupBranch(loopBody, "err == nil",
			"var semantic *semanticAuthorityWriteTx",
			"semantic, err = p.finalizeMetadataAuthorization(ctx, w, stage, finalRead)",
			"if err == nil && (protectedChange || ordinaryGroup) { err = stage.approveProtectedApply(ctx, semantic, work) }",
			"if err == nil && ordinaryRR != nil { err = stage.acceptOrdinaryMirror(ctx, semantic) }",
			"if err == nil { err = ctx.Err() }")
		if branch == nil || len(branch.Body.List) != 6 {
			continue
		}
		success, ok := branch.Body.List[5].(*ast.IfStmt)
		if !ok || childAuthorityText(success.Cond) != "err == nil" || len(success.Body.List) == 0 {
			continue
		}
		last, ok := success.Body.List[len(success.Body.List)-1].(*ast.ReturnStmt)
		if ok && childAuthoritySame(last, "return out, nil") {
			allowed = last
		}
	}
	return allowed != nil && censusReturns(open.Body, func(ret *ast.ReturnStmt) bool {
		return ret == allowed || censusErrorReturn(ret, "nil")
	})
}
