// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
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

func metadataAuthorizationProof(source fs.FS) (read, update string, err error) {
	files := map[string]*ast.File{}
	for _, dir := range []string{"cmd/kaname/", metadataApp, metadataPG} {
		entries, err := fs.ReadDir(source, strings.TrimSuffix(dir, "/"))
		if err != nil {
			return "", "", err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			// В композиционном корне и пакете обработчика ищем также все записи
			// в поля. В PostgreSQL читаем файлы участвующих реализаций.
			if dir == metadataPG {
				switch name {
				case "resource_metadata.go", "metadata_mutation_operation.go",
					"metadata_mutation_external.go", "metadata_mutation_writer.go":
				default:
					continue
				}
			}
			path := dir + name
			body, err := fs.ReadFile(source, path)
			if err != nil {
				return "", "", err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, body, parser.SkipObjectResolution)
			if err != nil {
				return "", "", fmt.Errorf("разбор пути метаданных %s: %w", path, err)
			}
			files[path] = file
		}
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
	serve := routeFunction(files["cmd/kaname/serve.go"], "runServe")
	if serve == nil || mount == nil || wire == nil || serve.Body == nil {
		return false
	}
	svcs := routeDirectDefinition(serve, "svcs")
	if svcs == nil || routeLocalBindings(serve)["svcs"] != 1 ||
		routeLocalBindings(serve)["buildServices"] != 0 || routeLocalBindings(serve)["registerPublicServices"] != 0 {
		return false
	}
	construct, ok := svcs.Rhs[0].(*ast.CallExpr)
	if !ok || !routeIdent(construct.Fun, "buildServices") || build == nil || build.Body == nil || len(build.Body.List) == 0 ||
		!childAuthorityImports(wire, map[string]string{"resourcemetadataapp": strings.TrimSuffix(metadataApp, "/"), "kanamepg": strings.TrimSuffix(metadataPG, "/")}) ||
		!routeFieldType(wire, "services", "resourceMetadata", childAuthorityModule+strings.TrimSuffix(metadataApp, "/"), "Handler") {
		return false
	}
	ret, ok := build.Body.List[len(build.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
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
	if field == nil || !childAuthorityImports(mount, map[string]string{"iamv1": "pkg/api/kaname/cloud/iam/v1"}) ||
		!routeBindingUntouched(public, "svcs", "resourceMetadata") ||
		!childAuthorityStatements(public, `if svcs != nil && svcs.resourceMetadata != nil {
 iamv1.RegisterResourceMetadataServiceServer(srv, svcs.resourceMetadata)
}`) {
		return false
	}
	mounted := childAuthorityStatementIndex(serve, "registerPublicServices(publicAdmission.Registrar(grpcSrv), svcs, opsRepo)")
	if mounted < 0 || svcs.End() >= serve.Body.List[mounted].Pos() {
		return false
	}
	// Writer настройки вправе заменить только копию обработчика. Проверка
	// этого перехода нужна и Get, иначе новый обработчик мог бы заменить Reader.
	withUpdate := routeMethod(files[metadataApp+"update.go"], "Handler", "WithUpdate")
	if !metadataWholeBody(withUpdate,
		`if h == nil || update == nil || !metadataUpdateCatalogReady(catalog) { return nil, errors.New("resource metadata update admission unavailable") }`,
		"next := *h", "next.update, next.updateCatalog = update, catalog", "return &next, nil") ||
		!metadataInstaller(files, installer) {
		return false
	}
	write := installer.Body.List[len(installer.Body.List)-2]
	return metadataExclusiveFieldWrites(files, "cmd/kaname/", "resourceMetadata", field, write) &&
		metadataExclusiveFieldWrites(files, metadataApp, "update", nil, withUpdate.Body.List[2]) &&
		metadataExclusiveFieldWrites(files, metadataApp, "updateCatalog", nil, withUpdate.Body.List[2])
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

func metadataReadQuestion(files map[string]*ast.File) bool {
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
			"authzcascade": "internal/authzcascade", "relverdict": metadataPG + "relverdict",
			"personmarks": metadataPG + "personmarks", "service": "internal/service",
			"resource_mirror": metadataPG + "resource_mirror",
		}) || !metadataPGXImport(repo) {
		return false
	}
	query := false
	for _, decl := range repo.Decls {
		if childAuthoritySame(decl, `const externalMetadataGet = `+"\x60"+`
 SELECT r.object_type, statement_timestamp()
   FROM kaname.catalog_resource r
   JOIN kaname.catalog_verb v ON (v.module, v.resource) = (r.module, r.resource)
  WHERE r.dotted = $1 AND r.live AND r.module <> 'iam'
    AND v.live AND v.per_object AND v.verb = 'get'`+"\x60") {
			query = true
		}
	}
	if !query || !childAuthoritySingleResult(read, "out", nil) {
		return false
	}
	bindings := routeLocalBindings(read)
	begin := childAuthorityStatementIndex(read, "tx, err := r.primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})",
		`if err != nil { return out, fmt.Errorf("%w: открыть снимок метаданных: %w", iamerr.ErrUnavailable, err) }`)
	question := childAuthorityStatementIndex(read,
		"var modelType string", "var decisionAt time.Time",
		"err = tx.QueryRow(ctx, externalMetadataGet, dottedType).Scan(&modelType, &decisionAt)",
		"if errors.Is(err, pgx.ErrNoRows) || grantcapability.IsInternalObjectType(modelType) { return out, iamerr.ErrPermissionDenied }",
		`if err != nil { return out, fmt.Errorf("%w: прочитать тип и действие метаданных: %w", iamerr.ErrUnavailable, err) }`,
		`const relation = "v_get"`, "if !r.plans.Declares(modelType, relation) { return out, iamerr.ErrUnavailable }",
		"verdict := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, r.plans, decisionAt), personmarks.NewTransaction(tx))",
		`checker := service.NewAuthorizeService(service.AuthorizeServiceConfig{
 Relations: verdict, ClusterAdminChecker: verdict, Now: func() time.Time { return decisionAt },
})`,
		`result, err := checker.CheckRelation(ctx, service.CheckRelationRequest{Subject: subject, Relation: relation, Object: modelType + ":" + objectID})`,
		`if err != nil { return out, fmt.Errorf("%w: проверить чтение метаданных: %w", iamerr.ErrUnavailable, err) }`,
		"if !result.Allowed { return out, iamerr.ErrPermissionDenied }",
		"row, found, err := resource_mirror.GetByObject(ctx, tx, dottedType, objectID)")
	return begin >= 0 && question > begin &&
		bindings["ctx"] == 1 && bindings["subject"] == 1 && bindings["tx"] == 1 &&
		bindings["dottedType"] == 1 && bindings["objectID"] == 1 && bindings["externalMetadataGet"] == 0 &&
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
	return metadataStartupWriters(files, installer) && metadataUpdateDispatch(files) && metadataWriterQuestion(files)
}

func metadataStartupWriters(files map[string]*ast.File, installer *ast.FuncDecl) bool {
	server := files["cmd/kaname/serve.go"]
	serve := routeFunction(server, "runServe")
	setup := childAuthorityStatementIndex(serve, "var metadataWriters resourceMetadataUpdateInstaller",
		"if stagedMetadataWriters != nil { metadataWriters = stagedMetadataWriters }")
	wire := childAuthorityStatementIndex(serve, `if err := svcs.wireResourceMetadataUpdate(ctx, permRegistry, metadataWriters, opsRepo); err != nil {
 logger.Warn("обновление меток внешних ресурсов недоступно", slog.Any("error", err))
}`)
	mount := childAuthorityStatementIndex(serve, "registerPublicServices(publicAdmission.Registrar(grpcSrv), svcs, opsRepo)")
	full := routeStartupBranch(serve, "fullStartup != nil",
		"participants, composeErr := wireFullStartupServices(ctx, fullStartup, kanameRepo, svcs, pool, roleDependencies...)",
		`if composeErr != nil { return startupFailureAt(fmt.Errorf("authority-protocol full public composition: %w", composeErr)) }`,
		"admissionParticipant = participants.admission",
		"resourceObjectParticipant = participants.objects",
		"groupObjectParticipant, bindingStageParticipant = participants.groups, participants.bindings",
		"if publication != nil { metadataWriters = publication.writers } else if participants.metadata != nil { metadataWriters = participants.metadata }")
	if installer == nil || setup < 0 || wire <= setup || mount <= wire || full == nil ||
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
	if admission != 0 || mutation <= admission || !routeBindingUntouched(execute, "u", "writer") {
		return false
	}
	bindings := routeLocalBindings(execute)
	return bindings["ctx"] == 2 && bindings["root"] == 1 && bindings["pending"] == 1 &&
		metadataExclusiveFieldWrites(files, metadataApp, "writer", nil, nil)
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
		!metadataPreparedMirrorWrite(write) {
		return false
	}
	file = files[metadataPG+"metadata_mutation_writer.go"]
	gate := routeMethod(file, "MetadataMutationWriters", "finalizeMetadataAuthorization")
	open := routeMethod(file, "MetadataMutationWriters", "openMetadataTx")
	stage := routeMethod(file, "MetadataMutationWriters", "stage")
	return childAuthorityStatements(stage,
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
		open, ok := call.Args[1].(*ast.FuncLit)
		return ok && len(open.Body.List) == 3 && childAuthoritySame(open.Body.List[2],
			"return p.openMetadataTx(ctx, request, actor, &mirrorWork, proof)") &&
			i+1 < len(write.Body.List) && childAuthoritySame(write.Body.List[i+1], "if err != nil { return domain.ResourceMetadata{}, err }")
	}
	return false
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
	return allowed != nil && !routeAny(open.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt:
			return node != allowed && (len(node.Results) != 2 || !routeIdent(node.Results[0], "nil") || routeIdent(node.Results[1], "nil"))
		case *ast.BranchStmt:
			return node.Tok == token.GOTO
		}
		return false
	})
}
