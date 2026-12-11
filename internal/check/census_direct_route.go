// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const directAppDir = "internal/apps/kaname/api/internal_iam"
const directAppImport = "github.com/PRO-Robotech/kaname/" + directAppDir
const directPGImport = "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
const directOrdinaryBodySQL = "20261130090150_ordinary_registration_body.sql"
const directOrdinaryEntrySQL = "20261130090200_ordinary_registration_admission.sql"
const directOrdinaryCustodySQL = "20261130152100_cross_project_resource_reregistration.sql"
const directOrdinaryRuntimeSQL = "20261130152200_ordinary_registration_runtime_oid.sql"

// CensusDirectProducerMigrationPath holds the ordinary command's SQL sources.
const CensusDirectProducerMigrationPath = "internal/migrations/" + migrations.RegistryDeliveryFile

// CensusDirectProducers доказывает отдельную ограниченную форму посева:
// Test → concrete use-case с установленным подписанным runner → Register →
// canonical registration command. Runtime production traverses the Go
// adapter. The fresh participant fixture traverses the ordinary SQL seat.
// An arbitrary branch, loop, or closure does not witness a call. Неизвестная передача
// world/поля, неоднозначное имя и перезапись снимают доказательство. Это не
// общий анализ потока и не замена независимого доказательства RPC-пути.
func CensusDirectProducers(corpus map[string][]byte) (map[string]bool, int, error) {
	return censusDirectProducers(corpus, parseProducerSource)
}

// ProducerSourceCache reuses immutable syntax trees across variants of a
// corpus. Each call rebuilds the package index from the supplied file names
// and evaluates the proof again. Its zero value is ready for one caller.
type ProducerSourceCache struct {
	files map[string]producerSource
}

type producerSource struct {
	body []byte
	file *ast.File
}

func (c *ProducerSourceCache) Direct(corpus map[string][]byte) (map[string]bool, int, error) {
	return censusDirectProducers(corpus, c.parse)
}

func (c *ProducerSourceCache) parse(name string, body []byte) (*ast.File, error) {
	if source, ok := c.files[name]; ok && bytes.Equal(source.body, body) {
		return source.file, nil
	}
	file, err := parseProducerSource(name, body)
	if err != nil {
		return nil, err
	}
	if c.files == nil {
		c.files = make(map[string]producerSource)
	}
	c.files[name] = producerSource{body: bytes.Clone(body), file: file}
	return file, nil
}

func parseProducerSource(name string, body []byte) (*ast.File, error) {
	return parser.ParseFile(token.NewFileSet(), name, body, parser.SkipObjectResolution)
}

func censusDirectProducers(corpus map[string][]byte, parse func(string, []byte) (*ast.File, error)) (map[string]bool, int, error) {
	files := map[string]*ast.File{}
	packages := map[string]map[string]*ast.File{}
	for rel, body := range corpus {
		if rel == CensusDirectProducerMigrationPath {
			continue
		}
		f, err := parse(rel, body)
		if err != nil {
			return nil, 0, fmt.Errorf("разбор direct producer %s: %w", rel, err)
		}
		files[rel] = f
		if strings.HasSuffix(rel, "_test.go") {
			key := path.Dir(rel) + "/" + f.Name.Name
			if packages[key] == nil {
				packages[key] = map[string]*ast.File{}
			}
			packages[key][rel] = f
		}
	}
	uc := files[directAppDir+"/register_resource.go"]
	adapter := files["internal/repo/kaname/pg/resource_mirror_emitter.go"]
	if uc == nil || adapter == nil {
		return nil, 0, fmt.Errorf("неполный корпус direct use-case→mirror")
	}
	result := map[string]bool{}
	if !directProductionProof(files, uc, adapter) {
		return result, 0, nil
	}
	ordinary := sync.OnceValue(func() bool {
		return directOrdinaryRegistrationProof(files, corpus[CensusDirectProducerMigrationPath])
	})
	count := 0
	for key, pkg := range packages {
		booleanBindingsSafe := true
		for _, f := range pkg {
			booleanBindingsSafe = booleanBindingsSafe && directBooleanLiteralsUnshadowed(f)
		}
		if !booleanBindingsSafe {
			continue
		}
		if directParticipantFixtureProof(files, pkg) && ordinary() {
			result[key] = true
			count++
		}
		for _, f := range pkg {
			for _, d := range f.Decls {
				factory, ok := d.(*ast.FuncDecl)
				if !ok || factory.Recv != nil || factory.Body == nil || factory.Type.Results == nil {
					continue
				}
				// Оба доказательства чистые: дешёвые отказы формы предшествуют
				// поиску вызовов во всех Test пакета. Критерий A && B не меняется.
				if directFactoryProof(files, pkg, f, factory) && directFactoryCalled(files, pkg, factory) {
					result[key] = true
					count++
				}
			}
		}
	}
	return result, count, nil
}

func directProductionProof(files map[string]*ast.File, uc, adapter *ast.File) bool {
	const typ = "RegisterResourceUseCase"
	if !routeConstructor(uc, "NewRegisterResourceUseCase", typ, "", -1) ||
		!routeSignedRegisterDecision(files, uc, directAppDir) ||
		!directSignedEntryProof(uc) || !directSignedDispatchProof(uc, files[directAppDir+"/resource_decision.go"]) ||
		!routePreparedRegistration(files) || !directPreparedRowProof(files) || !directPreparedWriteProof(files) ||
		!routeConstructor(adapter, "NewResourceMirrorEmitter", "ResourceMirrorEmitter", "", -1) {
		return false
	}
	method := routeMethod(adapter, "ResourceMirrorEmitter", "UpsertTx")
	return routeBindingUntouched(method, routeReceiver(method), "") &&
		childAuthorityImports(adapter, map[string]string{"resource_mirror": EdgeProducerImport}) &&
		routeLocalBindings(method)["row"] == 1 && routeLocalBindings(method)["tx"] == 1 &&
		routeLocalBindings(method)["txAsPgx"] == 0 &&
		childAuthorityStatementIndex(method, `out, err := resource_mirror.UpsertTx(ctx, txAsPgx(tx), resource_mirror.Row{
			ObjectType: row.ObjectType, ObjectID: row.ObjectID, ParentProjectID: row.ParentProjectID,
			ParentAccountID: row.ParentAccountID, ParentChain: row.ParentChain, Labels: row.Labels,
			SourceVersion: row.SourceVersion,
		})`) == 0
}

// Fresh writes change the mirror projection and route through the ordinary seat.
// That seat issues the same registration command inside SQL, with its signed
// row and transaction rather than through the runtime seat's Go adapter.
func directOrdinaryRegistrationProof(files map[string]*ast.File, migration []byte) bool {
	const dir = "internal/repo/kaname/pg/"
	apply := routeMethod(files[dir+"resource_registration_ordinary_seat.go"], "ordinaryRegistrationSeat", "authorizeAndApply")
	once := routeMethod(files[dir+"resource_decision_run.go"], "ResourceDecisionRunner", "runResourceDecisionOnce")
	run := routeMethod(files[dir+"resource_decision_run.go"], "ResourceDecisionRunner", "RunResourceDecision")
	rcAt := childAuthorityStatementIndex(once, "rc, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})")
	if rcAt < 0 {
		return false
	}
	rc := &ast.FuncDecl{Body: &ast.BlockStmt{List: once.Body.List[rcAt+1:]}}
	if !routeSwitchCase(rc, "", "ordinary != nil", "result, err = ordinary.authorizeAndApply(ctx, r.gate, writer, proposal)") ||
		!routeSwitchCase(rc, "", "seat == resourceOrdinarySeat",
			"ordinary, writer, err = r.publicationExecutor.prepareOrdinaryRegistration(ctx, rc, proposal, registration, recipients, issuer)") ||
		!directOrdinaryAttempt(run) || !childAuthorityStatements(apply,
		`const query = `+"`SELECT kaname.authority_resource_ordinary_registration_apply_v1($1::jsonb,$2::timestamptz,$3,$4,$5)`"+`
			`,
		`if err := w.tx.QueryRow(ctx, query, proposal.intent, lifetime.at, s.issuer.plan.request.actor.ID,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&applied); err != nil {
				return empty, registrationIssuerSQLFailure(err)
			}`,
	) {
		return false
	}
	entrySource := migrations.RegistryDeliveryUpSection(migration, directOrdinaryEntrySQL)
	entry := directSQLOperators(directSQLRoutine(entrySource, "authority_resource_ordinary_registration_apply_v1", "$apply$"))
	if entry != "BEGIN RETURN kaname._authority_ordinary_registration_body_v1(p_intent,p_decision_at,p_actor,p_rows,p_reads); END;" {
		return false
	}
	body := directSQLOperators(directOrdinaryInstalledBody(migration))
	if strings.Count(body, " RETURN ") != 1 {
		return false
	}
	const capture = `manifest:=kaname._authority_resource_manifest_v2();
		certificate:=manifest->'registration_certificate';
		commands:=manifest#>'{registration_program,commands}';
		physical:=manifest->'registration_physical';
		input_command:=certificate->'input_command';
		tuple_value:=certificate->'tuple';
		result_value:=manifest#>'{registration_body,result}';
		model:=certificate->>'model_type'; dotted:=certificate->>'object_type'; identifier:=certificate->>'object_id';`
	const accepted = `OR (input_command->>'dotted_type',input_command->>'object_id') IS DISTINCT FROM (dotted,identifier)
		OR coalesce(model,'')='' OR coalesce(dotted,'')='' OR coalesce(identifier,'')='' OR coalesce(module_value,'')=''
		OR tuple_value->>'Object' IS DISTINCT FROM model||':'||identifier
		OR coalesce(relation_value,'')='' OR coalesce(subject_value,'')=''
		OR jsonb_typeof(commands) IS DISTINCT FROM 'array' OR commands#>>'{0,kind}' IS DISTINCT FROM 'mirror'
		OR manifest#>'{registration_body,program,commands}' IS DISTINCT FROM commands
		OR result_value->>'CatalogType' IS DISTINCT FROM dotted OR jsonb_typeof(result_value->'Changed') IS DISTINCT FROM 'boolean'
		OR jsonb_typeof(result_value->'ProjectionUnchanged') IS DISTINCT FROM 'boolean' THEN
		RAISE EXCEPTION 'ordinary registration closed body is missing or changed' USING ERRCODE='42501';
		END IF;
		version_value:=kaname._authority_resource_registration_version_v2(input_command->>'source_version');`
	const command = `FOR ordinal IN 1..command_count LOOP
		command_value:=kaname.authority_resource_registration_step_v2(ordinal);
		IF command_value IS DISTINCT FROM commands->(ordinal-1) THEN
			RAISE EXCEPTION 'ordinary registration current command differs' USING ERRCODE='42501';
		END IF;
		row_value:=command_value->'row';
		CASE command_value->>'kind'
		WHEN 'mirror' THEN
			INSERT INTO kaname.resource_registration_command(dotted_type,object_id,parent_project_id,parent_account_id,labels,source_version,parent_chain)
			VALUES(dotted,identifier,input_command->>'parent_project_id',input_command->>'parent_account_id',input_command->'labels',
				version_value,ARRAY(SELECT v FROM jsonb_array_elements_text(input_command->'parent_chain') WITH ORDINALITY e(v,i) ORDER BY i))
			RETURNING type_live,model_type,applied,projection_unchanged INTO STRICT outcome;
			IF outcome.type_live IS DISTINCT FROM true OR outcome.model_type IS DISTINCT FROM model
				OR to_jsonb(outcome.applied) IS DISTINCT FROM command_value->'applied'
				OR to_jsonb(outcome.projection_unchanged) IS DISTINCT FROM command_value->'projection_unchanged' THEN
				RAISE EXCEPTION 'ordinary registration mirror outcome changed' USING ERRCODE='42501';
			END IF;
		WHEN 'scope_clear' THEN`
	const completed = `SET CONSTRAINTS pg_temp.authority_resource_completion IMMEDIATE;
		UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='complete'
		WHERE e.singleton AND e.nonce::text=proof->>'nonce' AND e.phase='body';
		IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration completion is out of order' USING ERRCODE='42501'; END IF;
		RETURN jsonb_build_object('result',result_value,'decision_at',p_decision_at,'rows',rows_used,'reads',reads_used);
		END;`
	capturedAt := strings.Index(body, directSQLOperators(capture))
	acceptedAt := strings.Index(body, directSQLOperators(accepted))
	countAt := strings.Index(body, "command_count:=jsonb_array_length(commands);")
	commandAt := strings.Index(body, directSQLOperators(command))
	return capturedAt >= 0 && acceptedAt > capturedAt && countAt > acceptedAt && commandAt > countAt &&
		strings.HasSuffix(body, directSQLOperators(completed))
}

func directOrdinaryAttempt(run *ast.FuncDecl) bool {
	if run == nil || run.Body == nil || len(run.Body.List) == 0 {
		return false
	}
	ret, ok := run.Body.List[len(run.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := routeUnparen(ret.Results[0]).(*ast.CallExpr)
	if !ok || !routeIdent(call.Fun, "runResourceAttempts") || len(call.Args) != 2 {
		return false
	}
	attempt, ok := routeUnparen(call.Args[1]).(*ast.FuncLit)
	if !ok || len(attempt.Body.List) != 5 {
		return false
	}
	failure, ok := attempt.Body.List[3].(*ast.IfStmt)
	return ok && failure.Init == nil && failure.Else == nil &&
		childAuthorityText(failure.Cond) == "errors.As(err, &route) && route.cleanup == nil" &&
		routeSwitchCase(&ast.FuncDecl{Body: failure.Body}, "route.cause", "errRouteOrdinaryRegistration",
			`if r.publicationExecutor == nil {
				return result, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Registration Grant writer unavailable")
			}`,
			"ordinary := *r",
			"ordinary.repo = r.publicationExecutor.repo",
			"return ordinary.runResourceDecisionOnPool(ctx, in, budget, resourceOrdinarySeat)",
		)
}

// Only the named routine in the applied migration can witness the SQL write.
func directSQLRoutine(source []byte, name, delimiter string) string {
	up := string(source)
	signature := "CREATE FUNCTION kaname." + name + "("
	if strings.Count(up, signature) != 1 {
		return ""
	}
	_, declaration, _ := strings.Cut(up, signature)
	_, after, found := strings.Cut(declaration, " AS "+delimiter)
	if !found {
		return ""
	}
	body, _, found := strings.Cut(after, delimiter+";")
	if !found || strings.Contains(body, "/*") {
		return ""
	}
	return body
}

func directSQLOperators(source string) string {
	return strings.Join(strings.Fields(stripSQLComments(source)), " ")
}

const directOrdinaryBodySignature = "_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)"

var directOrdinaryRewriteRow = regexp.MustCompile(`(?m)^  \('` + regexp.QuoteMeta(directOrdinaryBodySignature) +
	`',
   '([0-9a-f]{64})',
   '([0-9a-f]{64})',
   jsonb_build_array\(([\s\S]*?)\)\),?$`)
var directOrdinaryRewritePair = regexp.MustCompile(`^jsonb_build_array\(\$before\$([\s\S]*?)\$before\$,\$after\$([\s\S]*?)\$after\$\)`)

// Replays only the named prosrc transformations that goose applies, in order.
// Match the fixed migration envelope before consuming its exact dollar-quoted
// edit pairs. PostgreSQL hashes raw prosrc bytes, including comments and spaces.
func directOrdinaryInstalledBody(migration []byte) string {
	bodySource := migrations.RegistryDeliveryUpSection(migration, directOrdinaryBodySQL)
	body := directSQLRoutine(bodySource, "_authority_ordinary_registration_body_v1", "$body$")
	for _, patch := range []struct {
		file, tag, diagnostic, before, after string
		edits                                int
	}{
		{directOrdinaryCustodySQL, "registration", "resource re-registration",
			"055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108",
			"5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8", 2},
		{directOrdinaryRuntimeSQL, "runtime_oid", "ordinary registration runtime OID",
			"5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8",
			"9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9", 9},
	} {
		up := string(migrations.RegistryDeliveryUpSection(migration, patch.file))
		prefix, tail, opened := strings.Cut(up, " FOR patch IN SELECT * FROM (VALUES\n")
		rows, suffix, closed := strings.Cut(tail, "\n ) AS rewrites(signature,before_hash,after_hash,edits) LOOP")
		if !opened || !closed || !directOrdinaryRewriteEnvelope(prefix, suffix, patch.tag, patch.diagnostic) {
			return ""
		}
		matches := directOrdinaryRewriteRow.FindAllStringSubmatch(rows, -1)
		if len(matches) != 1 || matches[0][1] != patch.before || matches[0][2] != patch.after ||
			fmt.Sprintf("%x", sha256.Sum256([]byte(body))) != patch.before {
			return ""
		}
		edits := matches[0][3]
		for i := range patch.edits {
			match := directOrdinaryRewritePair.FindStringSubmatch(edits)
			if match == nil || match[1] == "" || strings.Count(body, match[1]) != 1 {
				return ""
			}
			body = strings.Replace(body, match[1], match[2], 1)
			edits = strings.TrimSpace(edits[len(match[0]):])
			if i+1 < patch.edits {
				if edits == "" || edits[0] != ',' {
					return ""
				}
				edits = strings.TrimSpace(edits[1:])
			}
		}
		if edits != "" || fmt.Sprintf("%x", sha256.Sum256([]byte(body))) != patch.after {
			return ""
		}
	}
	return body
}

func directOrdinaryRewriteEnvelope(prefix, suffix, tag, diagnostic string) bool {
	wantPrefix := fmt.Sprintf(`SELECT pg_temp.kaname_registry_delivery_require_drain();
		SELECT kaname.authority_protocol_require_owner();
		DO $%s$
		DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
		BEGIN
		IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
			RAISE EXCEPTION '%s requires intact FULL storage' USING ERRCODE='55000';
		END IF;`, tag, diagnostic)
	wantSuffix := fmt.Sprintf(`fn:=to_regprocedure('kaname.'||patch.signature);
		SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
			FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
		IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
			OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
			RAISE EXCEPTION '%[1]s predecessor differs for %%',fn USING ERRCODE='55000';
		END IF;
		current_body:=previous;
		FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
			needle:=edit->>0;
			IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
				RAISE EXCEPTION '%[1]s edit differs for %%',fn USING ERRCODE='55000';
			END IF;
			current_body:=replace(current_body,needle,edit->>1);
		END LOOP;
		IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
			RAISE EXCEPTION '%[1]s replacement differs for %%',fn USING ERRCODE='55000';
		END IF;
		EXECUTE replace(definition,previous,current_body);
		IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
			IS DISTINCT FROM patch.after_hash THEN
			RAISE EXCEPTION '%[1]s installed body differs for %%',fn USING ERRCODE='55000';
		END IF;
		END LOOP;
		IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
			RAISE EXCEPTION '%[1]s FULL storage closure differs' USING ERRCODE='55000';
		END IF;
		END;
		$%[2]s$;
		SELECT pg_catalog.set_config('lock_timeout',
			pg_catalog.current_setting('kaname.registry_delivery_original_lock_timeout'), true);`, diagnostic, tag)
	return directSQLOperators(prefix) == directSQLOperators(wantPrefix) &&
		directSQLOperators(suffix) == directSQLOperators(wantSuffix)
}

// The real PostgreSQL fixture supplies a concrete Gen1 publication executor.
// Its subtest registers a fresh object before the subsequent update and removal.
func directParticipantFixtureProof(files, pkg map[string]*ast.File) bool {
	const dir = "internal/repo/kaname/pg/"
	file := pkg[dir+"resource_object_participant_integration_test.go"]
	wiring := pkg[dir+"reconcile_rules_t31_iam_integration_test.go"]
	pools := pkg[dir+"writer_protocol_integration_test.go"]
	if file == nil || wiring == nil || pools == nil ||
		!childAuthorityImports(file, map[string]string{
			"kanamepg": "internal/repo/kaname/pg",
			"iamv1":    "pkg/api/kaname/cloud/iam/v1",
		}) ||
		routeImport(file, "require") != "github.com/stretchr/testify/require" || !routeAliasUnshadowed(file, "require") ||
		!directParticipantRequest(file) || !directParticipantRegistrar(files, wiring) ||
		!directParticipantProjection(file, pools) ||
		!routeFluentPreserves(files, directAppDir, "RegisterResourceUseCase", "WithObjectReconciler", "resourceDecision", false) {
		return false
	}
	signed := routeMethod(file, "resourceParticipantFixture", "signedUC")
	setupAt := childAuthorityStatementIndex(signed,
		"runner, err := kanamepg.NewResourceDecisionRunner(f.r.ctx, f.r.repo, f.r.bundle, f.gate)",
		"require.NoError(t, err)",
		"runner, err = runner.WithGen1PublicationExecutor(f.r.ctx, kanamepg.New(executor, nil))",
		"require.NoError(t, err)",
		"f.engine, err = runner.NewObjectReconciler(nil)",
		"require.NoError(t, err)",
		"uc := newRegisterUCWired(f.r.runtime).WithRegistrationAuthority(f.gate).WithObjectReconciler(f.engine, nil).RequireSignedResourceDecisions()",
		"require.NoError(t, uc.WithResourceDecisionRunner(runner))",
		"return uc, executor",
	)
	if setupAt != 3 || !childAuthoritySame(signed.Body.List[0], "t.Helper()") ||
		!childAuthoritySame(signed.Body.List[1], "executor, _, _ := roleActorFiniteLogin(t, f.r)") ||
		!childAuthoritySame(signed.Body.List[2], `if tracer != nil {
			cfg := executor.Config()
			cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, tracer)
			var err error
			executor, err = pgxpool.NewWithConfig(f.r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(executor.Close)
		}`) ||
		routeLocalBindings(signed)["runner"] != 2 || routeLocalBindings(signed)["uc"] != 1 ||
		routeLocalBindings(signed)["newRegisterUCWired"] != 0 {
		return false
	}
	test := routeFunction(file, "TestResourceParticipantActualRegisterUpdateUnregister")
	if test == nil || test.Body == nil || len(test.Body.List) != 1 {
		return false
	}
	signature := *test
	signature.Body = nil
	if directTestParameter(file, &signature) != "t" {
		return false
	}
	loop, ok := test.Body.List[0].(*ast.RangeStmt)
	if !ok || loop.Tok != token.DEFINE || !routeIdent(loop.Key, "_") || !routeIdent(loop.Value, "strict") ||
		childAuthorityText(loop.X) != "[]bool{false, true}" || len(loop.Body.List) != 1 {
		return false
	}
	statement, ok := loop.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := routeUnparen(statement.X).(*ast.CallExpr)
	if !ok || !routeSelector(call.Fun, "t", "Run") || len(call.Args) != 2 ||
		childAuthorityText(call.Args[0]) != `fmt.Sprintf("strict=%t", strict)` {
		return false
	}
	subtest, ok := routeUnparen(call.Args[1]).(*ast.FuncLit)
	if !ok {
		return false
	}
	body := &ast.FuncDecl{Type: subtest.Type, Body: subtest.Body}
	return directTestParameter(file, body) == "t" && routeLocalBindings(body)["uc"] == 1 &&
		routeLocalBindings(body)["f"] == 1 && routeLocalBindings(body)["id"] == 1 &&
		routeLocalBindings(body)["version"] == 1 && routeLocalBindings(body)["newResourceParticipantFixtureWithGrant"] == 0 &&
		childAuthorityStatementIndex(body,
			"f := newResourceParticipantFixtureWithGrant(t, strict, true)",
			"uc, executor := f.signedUC(t, nil)",
			`const id = "participant-future-network"`,
			"version := time.Now().UTC()",
			"f.native(t, id, false)",
			"require.NoError(t, uc.Register(f.ctx, f.request(id, version, true)))",
			"f.native(t, id, true)",
			"f.assertRegistrationProjection(t, id, version)",
		) == 0
}

func directParticipantRequest(file *ast.File) bool {
	fixture := routeFunction(file, "newResourceParticipantFixtureWithGrant")
	request := routeMethod(file, "resourceParticipantFixture", "request")
	return childAuthorityStatementIndex(fixture, "t.Helper()", "r := writerProtocolRig(t)") == 0 &&
		routeLocalBindings(fixture)["r"] == 1 && directHeldFieldUnchanged(fixture, "r", "admin") &&
		directOnlyReturn(fixture, "return resourceParticipantFixture{r, p, beginner, engine, source, scene, foreign, member, bid, gate, ctx}") &&
		request != nil && request.Body != nil && len(request.Body.List) == 3 &&
		childAuthorityStatementIndex(request,
			"labels := map[string]string{}",
			`if visible { labels["visible"] = "yes" }`,
			`return &iamv1.RegisterResourceRequest{SubjectId: "project:" + f.scene.Project, Relation: "project",
				Object: "vpc_network:" + id, ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account,
				ParentChain: f.scene.ProjectChain(), Labels: labels, SourceVersion: timestamppb.New(version)}`,
		) == 0
}

func directParticipantProjection(file, pools *ast.File) bool {
	rig := routeFunction(pools, "writerProtocolRig")
	setup := routeFunction(pools, "writerProtocolRigBeforePreparation")
	connect := routeFunction(pools, "writerProtocolRigWithRuntimeGrants")
	projection := routeMethod(file, "resourceParticipantFixture", "assertRegistrationProjection")
	// The caller uses the shipped schema. Forward its empty variadic stage
	// unchanged through all three fixture helpers.
	for _, fn := range []*ast.FuncDecl{rig, setup, connect} {
		if fn == nil || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
			return false
		}
		param := fn.Type.Params.List[len(fn.Type.Params.List)-1]
		stage, ok := param.Type.(*ast.Ellipsis)
		if !ok || len(param.Names) != 1 || param.Names[0].Name != "stage" ||
			!routeIdent(stage.Elt, "migrationStage") || routeLocalBindings(fn)["stage"] != 1 {
			return false
		}
	}
	return childAuthorityStatementIndex(rig,
		"t.Helper()", "rig, owner := writerProtocolRigBeforePreparation(t, stage...)",
		"require.NoError(t, owner.PrepareAuthorityBundle(rig.ctx, rig.bundle))", "return rig") == 0 &&
		childAuthorityStatementIndex(setup, "t.Helper()", "return writerProtocolRigWithRuntimeGrants(t, true, stage...)") == 0 &&
		childAuthorityStatementIndex(connect, "t.Helper()", "ctx, admin, owner := authorityTestDB(t, stage...)") == 0 &&
		childAuthorityStatements(connect,
			"config := admin.Config()", "config.ConnConfig.User = role", "config.ConnConfig.Password = password",
			"config.AfterConnect = nil", "runtime, err := pgxpool.NewWithConfig(ctx, config)",
			"require.NoError(t, err)") &&
		childAuthorityStatements(connect, "rig := protocolRig{ctx, admin, runtime, kanamepg.New(runtime, nil), bundle, role, a, b}") &&
		routeLocalBindings(connect)["runtime"] == 1 && routeLocalBindings(connect)["admin"] == 1 &&
		routeLocalBindings(connect)["rig"] == 1 && routeLocalBindings(connect)["owner"] == 1 &&
		directHeldFieldUnchanged(connect, "rig", "admin") && directOnlyReturn(connect, "return rig, owner") &&
		projection != nil && projection.Body != nil && len(projection.Body.List) == 6 &&
		childAuthorityStatementIndex(projection,
			"t.Helper()", "var mirror bool", "var chain []string",
			`require.NoError(t, f.r.admin.QueryRow(f.ctx, `+"`"+`SELECT
				EXISTS (SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1
					AND source_version=$2 AND parent_project_id=$3 AND parent_account_id=$4 AND labels->>'visible'='yes'),
				ARRAY(SELECT parent_type || ':' || parent_id FROM kaname.resource_parent_edge
					WHERE object_type='vpc_network' AND object_id=$1 AND source_version=$2 ORDER BY depth)`+"`"+`,
				id, version, f.scene.Project, f.scene.Account).Scan(&mirror, &chain))`,
			"require.True(t, mirror)", "require.Equal(t, f.scene.ProjectChain(), chain)",
		) == 0
}

func directOnlyReturn(fn *ast.FuncDecl, statement string) bool {
	last := fn.Body.List[len(fn.Body.List)-1]
	return childAuthoritySame(last, statement) &&
		censusReturns(fn.Body, func(ret *ast.ReturnStmt) bool { return ret == last })
}

func directParticipantRegistrar(files map[string]*ast.File, wiring *ast.File) bool {
	fn := routeFunction(wiring, "newRegisterUCWired")
	if fn == nil || fn.Body == nil || len(fn.Body.List) != 1 || fn.Type.Results == nil ||
		len(fn.Type.Results.List) != 1 || !routeType(wiring, fn.Type.Results.List[0].Type, directAppImport, "RegisterResourceUseCase") {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	base, ok := routeUnwrapChain(files, wiring, ret.Results[0], directAppDir, "RegisterResourceUseCase", "resourceDecision", false, func(call *ast.CallExpr) bool {
		selector := routeUnparen(call.Fun).(*ast.SelectorExpr)
		return routeFluentPreserves(files, directAppDir, "RegisterResourceUseCase", selector.Sel.Name, "signedResourceDecisionsRequired", false)
	})
	return ok && routeImportedCall(wiring, base, directAppImport, "NewRegisterResourceUseCase")
}

// Connect the signed intent to the prepared row used by the runtime command.
// The catalog normalizes its type and parent derivation may fill an empty
// account. The request's object ID and source version survive both steps.
func directPreparedRowProof(files map[string]*ast.File) bool {
	const dir = "internal/repo/kaname/pg/"
	snapshot := routeMethod(files["internal/repo/kaname/resource_decision.go"], "ResourceDecisionIntent", "Snapshot")
	run := routeMethod(files[dir+"resource_decision_run.go"], "ResourceDecisionRunner", "RunResourceDecision")
	stageFile := files[dir+"resource_registration_stage.go"]
	prepareFile := files[dir+"resource_registration_prepare.go"]
	stage := routeMethod(stageFile, "ResourceDecisionRunner", "stageRegistration")
	prepare := routeFunction(prepareFile, "prepareResourceRegistration")
	if snapshot == nil || snapshot.Body == nil || len(snapshot.Body.List) != 4 ||
		childAuthorityStatementIndex(snapshot,
			"in.Mirror.ParentChain = slices.Clone(in.Mirror.ParentChain)",
			"in.Mirror.Labels = maps.Clone(in.Mirror.Labels)",
			"in.InitialAccessLabels = maps.Clone(in.InitialAccessLabels)", "return in") != 0 ||
		!childAuthorityStatements(run, "in := input.Snapshot()") ||
		routeLocalBindings(run)["in"] != 1 || routeLocalBindings(run)["input"] != 1 {
		return false
	}
	stageAt := childAuthorityStatementIndex(stage,
		"registration, err := prepareResourceRegistration(ctx, parents, module, in)",
		"if err != nil { return nil, err }",
		"if err = captureResourceDirectSources(ctx, parents, registration.catalog, registration.row.ObjectID, in.Action); err != nil { return nil, err }",
		"out := &resourceRegistrationStage{registration: registration, source: source}",
	)
	installationAt := childAuthorityStatementIndex(stage,
		"out.installation, err = captureResourceInstallation(ctx, tx, lifetime, module, out.footprint.registration, budget, registration.initialRegistrationPoint())",
		"if err != nil { return nil, err }",
	)
	if stageAt < 0 || routeLocalBindings(stage)["prepareResourceRegistration"] != 0 ||
		installationAt <= stageAt+4 || routeLocalBindings(stage)["captureResourceInstallation"] != 0 ||
		!directRegistrationInitialPointProof(files[dir+"resource_registration_initial_scope.go"]) ||
		routeLocalBindings(stage)["registration"] != 1 || !directValueBinding(stage, "in") ||
		!directPreparedReturn(stage, "out") ||
		!directRegistrationReferenceUnchanged(stageFile, stage, "out", "registration") || stageAt+4 >= len(stage.Body.List) {
		return false
	}
	withdraw, ok := stage.Body.List[stageAt+4].(*ast.IfStmt)
	if !ok || withdraw.Init != nil || withdraw.Else != nil ||
		childAuthorityText(withdraw.Cond) != "in.Action == kaname.ResourceDecisionUnregister" || len(withdraw.Body.List) == 0 ||
		!childAuthoritySame(withdraw.Body.List[0], "out.unregistration, err = prepareResourceUnregistration(ctx, registration, module.actor, r.facts)") ||
		!directRegistrationReferenceUnchanged(stageFile, stage, "registration", "row",
			stage.Body.List[stageAt+3], withdraw.Body.List[0], stage.Body.List[installationAt]) {
		return false
	}
	selectedAt := childAuthorityStatementIndex(prepare,
		"captured, err := parents.catalog(ctx, typ)",
		"if err != nil { return nil, err }",
		"selected, known := captured.selected()",
	)
	rowAt := childAuthorityStatementIndex(prepare,
		"prepared := &resourceRegistrationPreparation{input: in.Snapshot(), module: module, catalog: selected, row: in.Snapshot().Mirror, footprint: newResourceFootprint(), parents: parents}",
		"prepared.row.ObjectType = selected.identity.Dotted",
	)
	if selectedAt < 0 || rowAt <= selectedAt || !directValueBinding(prepare, "in") ||
		routeLocalBindings(prepare)["prepared"] != 1 || routeLocalBindings(prepare)["selected"] != 1 ||
		!directPreparedReturn(prepare, "prepared") {
		return false
	}
	const accountFill = `if prepared.row.ParentAccountID == "" && prepared.row.ParentProjectID != "" {
		prepared.row.ParentAccountID = prepared.hierarchies[0].AccountID
	}`
	for _, statement := range prepare.Body.List[rowAt+2:] {
		branch, ok := statement.(*ast.IfStmt)
		if ok && branch.Init == nil && childAuthorityText(branch.Cond) == "in.Action == kaname.ResourceDecisionRegister" {
			body := &ast.FuncDecl{Body: branch.Body}
			at := childAuthorityStatementIndex(body, accountFill)
			return at >= 0 && directRegistrationReferenceUnchanged(prepareFile, prepare, "prepared", "row", prepare.Body.List[rowAt+1], branch.Body.List[at])
		}
	}
	return false
}

// The installation reader receives a freshly derived coordinate, without a
// reference to the prepared row. Admit that call only with this read-only
// accessor and its exact provenance checks.
func directRegistrationInitialPointProof(file *ast.File) bool {
	point := routeMethod(file, "resourceRegistrationPreparation", "initialRegistrationPoint")
	return point != nil && point.Body != nil && len(point.Body.List) == 5 &&
		childAuthorityImports(file, map[string]string{"domain": "internal/domain", "kaname": "internal/repo/kaname"}) &&
		routeImport(file, "slices") == "slices" && routeAliasUnshadowed(file, "slices") &&
		childAuthorityStatements(point,
			`if p == nil || p.input.Action != kaname.ResourceDecisionRegister || !p.catalog.live ||
				!p.module.valid() || p.catalog.identity.Module != p.module.catalogModule ||
				p.catalog.identity.Module == "iam" || p.row.ObjectType != p.catalog.identity.Dotted ||
				!p.catalog.policy.PermanentProject || domain.FeedSourceForType(p.row.ObjectType) != domain.FeedMirror ||
				len(p.row.Labels) != 0 || len(p.input.InitialAccessLabels) != 0 ||
				p.row.SourceVersion.IsZero() || p.bindingRefuses || len(p.oldScopes) != 0 ||
				len(p.newScopes) != 1 || len(p.hierarchies) != 1 || !nativeQuestionToken(p.row.ObjectID) {
				return nil
			}`,
			"scope, hierarchy := p.newScopes[0], p.hierarchies[0]",
			`if !scope.Registered || domain.ScopeProject.ValidateAgainst("project", scope.ProjectID) != nil ||
				domain.ScopeAccount.ValidateAgainst("account", scope.AccountID) != nil ||
				p.row.ParentProjectID != scope.ProjectID || p.row.ParentAccountID != scope.AccountID ||
				hierarchy.ProjectID != scope.ProjectID || hierarchy.AccountID != scope.AccountID ||
				len(hierarchy.Links) < 2 || p.input.Tuple.User != hierarchy.Links[0] ||
				p.input.Tuple.Object != p.catalog.identity.ObjectType+":"+p.row.ObjectID ||
				!slices.Equal(hierarchy.Links, p.row.ParentChain) ||
				!slices.Equal(hierarchy.Links[len(hierarchy.Links)-2:], domain.ProjectHierarchy(scope.ProjectID, scope.AccountID).Links) {
				return nil
			}`,
			`switch p.input.Tuple.Relation {
			case "project":
				if len(hierarchy.Links) != 2 { return nil }
			case "parent":
				if len(hierarchy.Links) <= 2 { return nil }
			default:
				return nil
			}`,
			`return &registrationInitialPoint{
				account: domain.AccountID(scope.AccountID), project: scope.ProjectID,
				dotted: p.catalog.identity.Dotted, modelType: p.catalog.identity.ObjectType, objectID: p.row.ObjectID,
				sourceVersion: p.row.SourceVersion,
			}`,
		)
}

func directPreparedReturn(fn *ast.FuncDecl, name string) bool {
	last := fn.Body.List[len(fn.Body.List)-1]
	return childAuthoritySame(last, "return "+name+", nil") &&
		censusReturns(fn.Body, func(ret *ast.ReturnStmt) bool {
			return ret == last || (len(ret.Results) == 2 && routeIdent(ret.Results[0], "nil") && !routeIdent(ret.Results[1], "nil"))
		})
}

// Ignore the admitted mutations, then find writes to the field or its members
// and addresses that could hand either to a different writer.
func directHeldFieldUnchanged(fn *ast.FuncDecl, owner, field string, allowed ...ast.Stmt) bool {
	fieldIn := func(node ast.Node) bool {
		return routeAny(node, func(n ast.Node) bool {
			expr, ok := n.(ast.Expr)
			return ok && routeSelector(expr, owner, field)
		})
	}
	unchanged := true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if stmt, ok := n.(ast.Stmt); ok && slices.Contains(allowed, stmt) {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, target := range node.Lhs {
				unchanged = unchanged && !fieldIn(target)
			}
		case *ast.RangeStmt:
			unchanged = unchanged && !fieldIn(node.Key) && !fieldIn(node.Value)
		case *ast.IncDecStmt:
			unchanged = unchanged && !fieldIn(node.X)
		case *ast.UnaryExpr:
			unchanged = unchanged && (node.Op != token.AND || (!fieldIn(node.X) && !routeIdent(node.X, owner)))
		}
		return unchanged
	})
	return unchanged
}

// A reference copy of the prepared row still shares its map and slice.
// Permit scalar reads and explicit independent clones, and keep the mutable
// row and its reference fields out of unknown callees and local aliases.
func directRegistrationReferenceUnchanged(file *ast.File, fn *ast.FuncDecl, owner, protected string, allowed ...ast.Stmt) bool {
	if !directHeldFieldUnchanged(fn, owner, protected, allowed...) {
		return false
	}
	unchanged := true
	ast.PreorderStack(fn.Body, nil, func(n ast.Node, stack []ast.Node) bool {
		if !unchanged {
			return false
		}
		if stmt, ok := n.(ast.Stmt); ok && slices.Contains(allowed, stmt) {
			return false
		}
		switch node := n.(type) {
		case *ast.Ident:
			if node.Name == owner {
				parent, _ := directExpressionParent(stack)
				switch use := parent.(type) {
				case *ast.SelectorExpr:
					unchanged = use.Sel == node || routeUnparen(use.X) == node
				case *ast.AssignStmt:
					unchanged = use.Tok == token.DEFINE && slices.Contains(use.Lhs, ast.Expr(node))
				case *ast.ReturnStmt:
					unchanged = use == fn.Body.List[len(fn.Body.List)-1]
				default:
					unchanged = false
				}
			}
		case *ast.SelectorExpr:
			if routeIdent(node.X, owner) {
				unchanged = directRegistrationFieldRead(file, node, protected, stack)
			}
		}
		return unchanged
	})
	return unchanged
}

func directRegistrationFieldRead(file *ast.File, field *ast.SelectorExpr, protected string, stack []ast.Node) bool {
	if protected == "registration" {
		// The stage transfers its preparation by returning the stage itself.
		// Its other named fields do not expose the prepared row.
		switch field.Sel.Name {
		case "source", "footprint", "unregistration", "outputs", "installation", "native":
			return true
		}
		return false
	}
	switch field.Sel.Name {
	case "row":
		return directPreparedRowRead(file, field, stack)
	case "catalog", "module", "input", "hierarchies", "oldScopes", "newScopes", "footprint", "parents", "bindingRefuses":
		return true
	}
	return false
}

func directPreparedRowRead(file *ast.File, row *ast.SelectorExpr, stack []ast.Node) bool {
	parent, stack := directExpressionParent(stack)
	field, ok := parent.(*ast.SelectorExpr)
	if !ok || routeUnparen(field.X) != row {
		return false
	}
	switch field.Sel.Name {
	case "ObjectType", "ObjectID", "ParentProjectID", "ParentAccountID", "SourceVersion":
		return true
	case "Labels", "ParentChain":
		use, _ := directExpressionParent(stack)
		switch node := use.(type) {
		case *ast.IndexExpr:
			return routeUnparen(node.X) == field
		case *ast.RangeStmt:
			return routeUnparen(node.X) == field
		case *ast.CallExpr:
			if len(node.Args) != 1 || routeUnparen(node.Args[0]) != field {
				return false
			}
			pkg := "maps"
			if field.Sel.Name == "ParentChain" {
				pkg = "slices"
			}
			return routeImportedCall(file, node, pkg, "Clone")
		}
	}
	return false
}

func directExpressionParent(stack []ast.Node) (ast.Node, []ast.Node) {
	for len(stack) != 0 {
		last := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, parenthesized := last.(*ast.ParenExpr); !parenthesized {
			return last, stack
		}
	}
	return nil, nil
}

// The canonical command uses the prepared row and the same transaction owner.
// The shared proof binds preparation and command selection. These local checks
// keep insertions before the adapter, dispatch, and SQL from witnessing it.
func directPreparedWriteProof(files map[string]*ast.File) bool {
	const dir = "internal/repo/kaname/pg/"
	const preparation = "resourceRegistrationPreparation"
	executor := files[dir+"resource_registration_executor.go"]
	mirror := files[dir+"resource_mirror/emitter.go"]
	body := routeMethod(files[dir+"resource_registration_body.go"], preparation, "applyRegister")
	direct := routeMethod(executor, preparation, "applyPreparedDirect")
	if body == nil || body.Body == nil || len(body.Body.List) != 4 ||
		childAuthorityStatementIndex(body,
			"var out kaname.ResourceDecisionResult",
			"if p == nil || p.input.Action != kaname.ResourceDecisionRegister { return out, kaname.ErrSourceUnconfirmed }",
		) != 0 ||
		direct == nil || direct.Body == nil || len(direct.Body.List) != 7 ||
		childAuthorityStatementIndex(direct, "var values resourceRegistrationBodyValues", "var encoded []byte") != 0 ||
		!childAuthoritySame(direct.Body.List[4], `if values.Commands == nil || len(values.Commands) > 100000 ||
			values.TransactionAt.IsZero() || !values.DecisionAt.Equal(tx.lifetime.at) || values.Result.CatalogType != p.row.ObjectType {
			return kaname.ResourceDecisionResult{}, kaname.ErrSourceUnconfirmed
		}`) ||
		!childAuthoritySame(direct.Body.List[6], "return values.Result, ctx.Err()") {
		return false
	}
	command := routeMethod(executor, preparation, "applyDirectCommand")
	if command == nil || command.Body == nil || len(command.Body.List) != 2 ||
		!childAuthoritySame(command.Body.List[0], "scopes := NewRegistrationScopeReader()") ||
		routeLocalBindings(command)["c"] != 1 || routeLocalBindings(command)["ctx"] != 1 ||
		!routeBindingUntouched(command, "p", "row") || !directValueBinding(command, "tx") {
		return false
	}
	switchOnKind, ok := command.Body.List[1].(*ast.SwitchStmt)
	if !ok || switchOnKind.Init != nil || childAuthorityText(switchOnKind.Tag) != "c.Kind" {
		return false
	}
	for _, item := range switchOnKind.Body.List {
		clause := item.(*ast.CaseClause)
		if len(clause.List) == 1 && childAuthorityText(clause.List[0]) == `"mirror"` && len(clause.Body) != 5 {
			return false
		}
	}
	upsert := routeFunction(mirror, "UpsertTx")
	if upsert == nil || !routeBindingUntouched(upsert, "row", "") || routeLocalBindings(upsert)["ctx"] != 1 ||
		childAuthorityStatementIndex(upsert,
			`if tx == nil { return Outcome{}, fmt.Errorf("resource_mirror: tx must not be nil") }`,
			"labels := row.Labels",
			"if labels == nil { labels = map[string]string{} }",
			"payload, err := json.Marshal(labels)",
			`if err != nil { return Outcome{}, fmt.Errorf("resource_mirror: marshal labels: %w", err) }`,
			"var typeLive bool", "var modelType *string", "var outcome Outcome",
		) != 0 {
		return false
	}
	return len(upsert.Body.List) == 11 &&
		childAuthorityStatementIndex(upsert,
			`if !typeLive { return Outcome{}, iamerr.Wrapf(iamerr.ErrUnknownResourceType,
				"resource type %q is not a live entry of the platform resource catalog", row.ObjectType) }`,
			"return outcome, nil",
		) == 9 &&
		childAuthorityStatementIndex(routeFunction(files[dir+"service_tx.go"], "txAsPgx"),
			"pt, ok := tx.(pgx.Tx)",
			`if !ok { panic("kaname/repo/pg: service.Tx is not a pgx.Tx — composition root wired a non-pg transaction handle") }`,
			"return pt",
		) == 0
}

// Имя Test само по себе недостаточно: требуется сигнатура testing.T и
// непосредственный вызов однозначной factory из того же Go-пакета.
func directTestParameter(file *ast.File, fn *ast.FuncDecl) string {
	if fn.Recv != nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || fn.Type.Results != nil {
		return ""
	}
	field := fn.Type.Params.List[0]
	if len(field.Names) != 1 || !routeType(file, field.Type, "testing", "T") {
		return ""
	}
	ptr, ok := routeUnparen(field.Type).(*ast.StarExpr)
	if !ok {
		return ""
	}
	sel, ok := routeUnparen(ptr.X).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	alias, ok := routeUnparen(sel.X).(*ast.Ident)
	if !ok || !routeAliasUnshadowed(file, alias.Name) {
		return ""
	}
	name := field.Names[0].Name
	if routeLocalBindings(fn)[name] != 1 {
		return ""
	}
	return name
}

func directFactoryCalled(files, pkg map[string]*ast.File, factory *ast.FuncDecl) bool {
	unique := 0
	for _, f := range pkg {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == factory.Name.Name {
				unique++
			}
		}
	}
	if unique != 1 {
		return false
	}
	for _, f := range pkg {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			suffix := []rune(strings.TrimPrefix(fn.Name.Name, "Test"))
			if len(suffix) > 0 && unicode.IsLower(suffix[0]) {
				continue
			}
			param := directTestParameter(f, fn)
			if param == "" || routeLocalBindings(fn)[factory.Name.Name] != 0 {
				continue
			}
			if directStraightCalls(fn.Body, func(c *ast.CallExpr) bool {
				return routeIdent(c.Fun, factory.Name.Name) && len(c.Args) == 1 && routeIdent(c.Args[0], param)
			}, func(branch *ast.IfStmt, previous ast.Stmt) bool {
				return directErrorFatalGuard(files, pkg, f, fn, branch, previous)
			}) {
				return true
			}
		}
	}
	return false
}

func directFactoryProof(files, pkg map[string]*ast.File, file *ast.File, fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || len(fn.Body.List) < 3 {
		return false
	}
	ptr, ok := routeUnparen(fn.Type.Results.List[0].Type).(*ast.StarExpr)
	if !ok {
		return false
	}
	typ, ok := routeUnparen(ptr.X).(*ast.Ident)
	if !ok {
		return false
	}
	ret, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	world, ok := routeUnparen(ret.Results[0]).(*ast.Ident)
	if !ok || routeLocalBindings(fn)[world.Name] != 1 {
		return false
	}
	initial := routeDirectDefinition(fn, world.Name)
	if initial == nil || routeReturnedLiteral(initial.Rhs[0], typ.Name) == nil {
		return false
	}
	returns := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if _, ok := n.(*ast.ReturnStmt); ok {
			returns++
		}
		return true
	})
	if returns != 1 {
		return false
	}
	// Поле выводится из assignment и сверяется с единственным объявлением типа.
	for index, stmt := range fn.Body.List {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 || a.Pos() <= initial.Pos() {
			continue
		}
		lhs, ok := routeUnparen(a.Lhs[0]).(*ast.SelectorExpr)
		if !ok || !routeIdent(lhs.X, world.Name) || !directFieldType(pkg, typ.Name, lhs.Sel.Name) {
			continue
		}
		base, ok := routeUnparen(a.Rhs[0]).(*ast.CallExpr)
		if !ok || !routeImportedCall(file, base, directAppImport, "NewRegisterResourceUseCase") || len(base.Args) != 8 {
			continue
		}
		installAt, installed := directSignedWorldRunner(file, fn, index+1, world.Name, lhs.Sel.Name)
		if !installed {
			continue
		}
		prefixSafe := true
		for at, statement := range fn.Body.List[:index] {
			if directStops(statement) {
				var previous ast.Stmt
				if at > 0 {
					previous = fn.Body.List[at-1]
				}
				branch, ok := statement.(*ast.IfStmt)
				if !ok || !directErrorFatalGuard(files, pkg, file, fn, branch, previous) {
					prefixSafe = false
				}
			}
		}
		if !prefixSafe || !directWorldSafe(files, pkg, fn, world.Name, typ.Name, lhs.Sel.Name, initial, a, fn.Body.List[index+1:installAt], map[string]bool{}) {
			continue
		}
		tail := &ast.BlockStmt{List: fn.Body.List[installAt : len(fn.Body.List)-1]}
		if directWorldPath(pkg, tail, world.Name, typ.Name, lhs.Sel.Name, map[string]bool{}) {
			return true
		}
	}
	return false
}

// The concrete constructor result must be installed on the same typed field
// that Register uses. Only these immediate statements may configure that field.
func directSignedWorldRunner(file *ast.File, fn *ast.FuncDecl, at int, world, field string) (int, bool) {
	if at+4 >= len(fn.Body.List) {
		return 0, false
	}
	init, ok := fn.Body.List[at].(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 2 || len(init.Rhs) != 1 {
		return 0, false
	}
	runner, rok := routeUnparen(init.Lhs[0]).(*ast.Ident)
	err, eok := routeUnparen(init.Lhs[1]).(*ast.Ident)
	call, cok := routeUnparen(init.Rhs[0]).(*ast.CallExpr)
	if !rok || !eok || !cok || runner.Name == "_" || err.Name == "_" ||
		!routeImportedCall(file, call, directPGImport, "NewResourceDecisionRunner") || len(call.Args) != 4 {
		return 0, false
	}
	test := directTestParameterForFactory(file, fn)
	names := routeLocalBindings(fn)
	if test == "" || names[runner.Name] != 1 || names[err.Name] != 1 {
		return 0, false
	}
	registrar := world + "." + field
	next := &ast.FuncDecl{Body: &ast.BlockStmt{List: fn.Body.List[at+1:]}}
	return at + 4, childAuthorityStatementIndex(next,
		fmt.Sprintf("if %s != nil { %s.Fatal(%s) }", err.Name, test, err.Name),
		registrar+".RequireSignedResourceDecisions()",
		fmt.Sprintf("if failure := %s.WithResourceDecisionRunner(%s); failure != nil { %s.Fatal(failure) }", registrar, runner.Name, test),
	) == 0
}

func directTestParameterForFactory(file *ast.File, fn *ast.FuncDecl) string {
	copy := *fn
	declaration := *fn.Type
	declaration.Results = nil
	copy.Type = &declaration
	return directTestParameter(file, &copy)
}

func directFieldType(pkg map[string]*ast.File, typ, field string) bool {
	declarations := 0
	valid := false
	for _, f := range pkg {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, s := range g.Specs {
				t, ok := s.(*ast.TypeSpec)
				if !ok || t.Name.Name != typ {
					continue
				}
				declarations++
				st, ok := t.Type.(*ast.StructType)
				if !ok || t.Assign.IsValid() {
					continue
				}
				for _, member := range st.Fields.List {
					for _, id := range member.Names {
						if id.Name != field {
							continue
						}
						pointer, ok := routeUnparen(member.Type).(*ast.StarExpr)
						if !ok {
							continue
						}
						selector, ok := routeUnparen(pointer.X).(*ast.SelectorExpr)
						if !ok {
							continue
						}
						alias, ok := routeUnparen(selector.X).(*ast.Ident)
						valid = ok && routeAliasUnshadowed(f, alias.Name) && routeType(f, member.Type, directAppImport, "RegisterResourceUseCase")
					}
				}
			}
		}
	}
	return declarations == 1 && valid
}

func directMethod(pkg map[string]*ast.File, typ, name string) *ast.FuncDecl {
	var found *ast.FuncDecl
	for _, f := range pkg {
		if method := routeMethod(f, typ, name); method != nil {
			if found != nil {
				return nil
			}
			found = method
		}
	}
	return found
}

// Проверяются и невызванные ветки методов: они не доказывают посев, но
// потенциальная мутация всё равно должна снять доказательство неизменности.
func directWorldSafe(files, pkg map[string]*ast.File, fn *ast.FuncDecl, receiver, typ, field string, definition, initial *ast.AssignStmt, setup []ast.Stmt, seen map[string]bool) bool {
	if fn == nil || fn.Body == nil || (fn.Recv != nil && fn.Type.Results != nil) {
		return false
	}
	clone := *fn
	if definition != nil {
		// Только уже доказанное единственное w := &World{} становится входом
		// проверки неизменности. Общий RPC predicate и последующие записи прежние.
		if definition != routeDirectDefinition(fn, receiver) || routeLocalBindings(fn)[receiver] != 1 {
			return false
		}
		typCopy := *fn.Type
		params := *fn.Type.Params
		params.List = append(append([]*ast.Field{}, params.List...), &ast.Field{Names: []*ast.Ident{ast.NewIdent(receiver)}, Type: fn.Type.Results.List[0].Type})
		typCopy.Params = &params
		clone.Type = &typCopy
	}
	body := *fn.Body
	body.List = nil
	for _, s := range fn.Body.List {
		if s != initial && s != definition {
			body.List = append(body.List, s)
		}
	}
	clone.Body = &body
	if !routeBindingUntouched(&clone, receiver, field) {
		return false
	}
	allowed := map[ast.Node]bool{}
	methodCalls := map[ast.Node]bool{}
	if initial != nil {
		allowed[routeUnparen(initial.Lhs[0])] = true
	}
	routeAnyCall(&ast.BlockStmt{List: setup}, func(call *ast.CallExpr) bool {
		if sel, ok := routeUnparen(call.Fun).(*ast.SelectorExpr); ok && routeSelector(sel.X, receiver, field) {
			allowed[routeUnparen(sel.X)] = true
		}
		return false
	})
	valid := true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if !valid {
			return false
		}
		if c, ok := n.(*ast.CallExpr); ok {
			sel, ok := routeUnparen(c.Fun).(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if routeSelector(sel.X, receiver, field) {
				if !allowed[routeUnparen(sel.X)] && (sel.Sel.Name != "Register" || len(c.Args) != 2) {
					valid = false
					return false
				}
				allowed[routeUnparen(sel.X)] = true
			}
			if routeIdent(sel.X, receiver) {
				methodCalls[sel] = true
				key := typ + "." + sel.Sel.Name
				if seen[key] {
					valid = false
					return false
				}
				seen[key] = true
				method := directMethod(pkg, typ, sel.Sel.Name)
				if method == nil || !directWorldSafe(files, pkg, method, routeReceiver(method), typ, field, nil, nil, nil, seen) {
					valid = false
				}
				delete(seen, key)
			}
		}
		return true
	})
	// Любое другое употребление protected-поля — alias, method value или escape.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if star, ok := n.(*ast.StarExpr); ok && routeExprHasName(star.X, receiver) {
			valid = false
		}
		if s, ok := n.(*ast.SelectorExpr); ok {
			if routeSelector(s, receiver, field) && !allowed[s] {
				valid = false
			}
			if routeIdent(s.X, receiver) && directMethod(pkg, typ, s.Sel.Name) != nil && !methodCalls[s] {
				valid = false
			}
		}
		return true
	})
	return valid
}

func directWorldPath(pkg map[string]*ast.File, body *ast.BlockStmt, receiver, typ, field string, seen map[string]bool) bool {
	return directStraightCalls(body, func(c *ast.CallExpr) bool {
		if routeNestedSelector(c.Fun, receiver, field, "Register") && len(c.Args) == 2 {
			return true
		}
		sel, ok := routeUnparen(c.Fun).(*ast.SelectorExpr)
		if !ok || !routeIdent(sel.X, receiver) || seen[sel.Sel.Name] {
			return false
		}
		seen[sel.Sel.Name] = true
		method := directMethod(pkg, typ, sel.Sel.Name)
		return method != nil && directWorldPath(pkg, method.Body, routeReceiver(method), typ, field, seen)
	})
}

// Читается только линейная часть до return/перехода/цикла. У if исполняется
// init, но ни одна условная ветка не считается свидетелем. У &&/|| правая
// часть может не вычисляться; аргументы обычного вызова вычисляются всегда.
func directStraightCalls(body *ast.BlockStmt, predicate func(*ast.CallExpr) bool, guards ...func(*ast.IfStmt, ast.Stmt) bool) bool {
	if body == nil {
		return false
	}
	stopped := false
	var expression func(ast.Expr) bool
	expression = func(e ast.Expr) bool {
		if e == nil || stopped {
			return false
		}
		switch n := routeUnparen(e).(type) {
		case *ast.FuncLit:
			stopped = true
			return false
		case *ast.CallExpr:
			// Terminal/closure в аргументах не даёт объявить внешний call живым.
			if directStops(&ast.ExprStmt{X: n}) {
				stopped = true
				return false
			}
			if predicate(n) {
				return true
			}
			for _, arg := range n.Args {
				if expression(arg) {
					return true
				}
			}
		case *ast.BinaryExpr:
			if expression(n.X) {
				return true
			}
			if n.Op != token.LAND && n.Op != token.LOR {
				return expression(n.Y)
			}
		case *ast.UnaryExpr:
			return expression(n.X)
		}
		return false
	}
	var simple func(ast.Stmt) bool
	simple = func(s ast.Stmt) bool {
		switch n := s.(type) {
		case *ast.ExprStmt:
			return expression(n.X)
		case *ast.AssignStmt:
			for _, e := range n.Rhs {
				if expression(e) {
					return true
				}
			}
		case *ast.IfStmt:
			if n.Init != nil {
				return simple(n.Init)
			}
		}
		return false
	}
	for index, s := range body.List {
		if simple(s) {
			return true
		}
		if stopped {
			return false
		}
		if directStops(s) {
			var previous ast.Stmt
			if index > 0 {
				previous = body.List[index-1]
			}
			branch, ok := s.(*ast.IfStmt)
			if !ok || len(guards) != 1 || !guards[0](branch, previous) {
				return false
			}
		}
	}
	return false
}

// Не продолжаем после явного выхода либо неподдержанного перехода. Условный
// return также закрывает путь; исключение — явно false без подмены имени.
func directStops(stmt ast.Stmt) bool {
	if branch, ok := stmt.(*ast.IfStmt); ok {
		if branch.Init != nil && directStops(branch.Init) {
			return true
		}
		if routeIdent(branch.Cond, "false") {
			return branch.Else != nil && directStops(branch.Else)
		}
	}
	return routeAny(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.LabeledStmt:
			return true
		case *ast.FuncLit:
			// Даже немедленная closure требует другого разбора связывания.
			return true
		case *ast.CallExpr:
			return directTerminalCall(node)
		}
		return false
	})
}

func directTerminalCall(call *ast.CallExpr) bool {
	if routeIdent(call.Fun, "panic") {
		return true
	}
	if sel, ok := routeUnparen(call.Fun).(*ast.SelectorExpr); ok {
		switch sel.Sel.Name {
		case "Fatal", "Fatalf", "FailNow", "Skip", "Skipf", "SkipNow", "Goexit":
			return true
		}
	}
	return false
}

// Guard разрешён лишь непосредственно после call-result assignment либо в его
// if-init. Параметр, alias, literal, отложенная/ветвящаяся запись не являются
// результатом этого вызова. Известную локальную сигнатуру проверяем по error;
// внешний two-result setup остаётся явно условной предпосылкой, не успехом.
func directErrorFatalGuard(files, pkg map[string]*ast.File, file *ast.File, fn *ast.FuncDecl, branch *ast.IfStmt, previous ast.Stmt) bool {
	if branch.Else != nil || len(branch.Body.List) != 1 || fn.Type.Params == nil {
		return false
	}
	cond, ok := routeUnparen(branch.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !routeIdent(cond.Y, "nil") {
		return false
	}
	binding, ok := routeUnparen(cond.X).(*ast.Ident)
	if !ok || binding.Name == "_" {
		return false
	}
	tester := directParameterName(fn, 0)
	if tester == "" || binding.Name == tester || !routeParameter(fn, tester, file, "testing", "T") || routeLocalBindings(fn)[tester] != 1 {
		return false
	}
	expr, ok := branch.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	fatal, ok := routeUnparen(expr.X).(*ast.CallExpr)
	if !ok || (!routeSelector(fatal.Fun, tester, "Fatal") && !routeSelector(fatal.Fun, tester, "Fatalf")) {
		return false
	}
	statement := previous
	if branch.Init != nil {
		statement = branch.Init
	}
	assignment, ok := statement.(*ast.AssignStmt)
	if !ok || len(assignment.Rhs) != 1 || len(assignment.Lhs) == 0 || len(assignment.Lhs) > 2 || !routeIdent(assignment.Lhs[len(assignment.Lhs)-1], binding.Name) {
		return false
	}
	// Вне if-init принимается только новое прямое объявление результата.
	if assignment.Tok != token.DEFINE && (branch.Init == nil || assignment.Tok != token.ASSIGN || len(assignment.Lhs) != 2) {
		return false
	}
	if len(assignment.Lhs) == 2 && routeIdent(assignment.Lhs[0], binding.Name) {
		return false
	}
	call, ok := routeUnparen(assignment.Rhs[0]).(*ast.CallExpr)
	if !ok || directStops(assignment) {
		return false
	}
	if id, ok := routeUnparen(call.Fun).(*ast.Ident); ok && routeLocalBindings(fn)[id.Name] != 0 {
		return false
	}
	declaration, external := directSetupDeclaration(files, pkg, file, call)
	if external {
		return len(assignment.Lhs) == 2
	}
	if declaration == nil || declaration.Type.Results == nil {
		return false
	}
	results := []ast.Expr{}
	for _, field := range declaration.Type.Results.List {
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			results = append(results, field.Type)
		}
	}
	return len(results) == len(assignment.Lhs) && routeIdent(results[len(results)-1], "error")
}

// Разрешаются только package function и constructor().Method с видимой
// сигнатурой; локальные function values и произвольные receiver chains закрыты.
func directSetupDeclaration(files, pkg map[string]*ast.File, file *ast.File, call *ast.CallExpr) (*ast.FuncDecl, bool) {
	if id, ok := routeUnparen(call.Fun).(*ast.Ident); ok {
		var found *ast.FuncDecl
		for _, f := range pkg {
			if !directPredeclaredNamesUnshadowed(f, "error") {
				return nil, false
			}
			if fn := routeFunction(f, id.Name); fn != nil {
				if found != nil {
					return nil, false
				}
				found = fn
			}
		}
		return found, false
	}
	sel, ok := routeUnparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	if alias, ok := routeUnparen(sel.X).(*ast.Ident); ok {
		imported := routeImport(file, alias.Name)
		if imported == "" || !routeAliasUnshadowed(file, alias.Name) {
			return nil, false
		}
		const module = "github.com/PRO-Robotech/kaname/"
		if !strings.HasPrefix(imported, module) {
			return nil, true
		}
		var found *ast.FuncDecl
		for rel, f := range files {
			if path.Dir(rel) == strings.TrimPrefix(imported, module) && !strings.HasSuffix(rel, "_test.go") {
				if !directPredeclaredNamesUnshadowed(f, "error") {
					return nil, false
				}
				if fn := routeFunction(f, sel.Sel.Name); fn != nil {
					if found != nil {
						return nil, false
					}
					found = fn
				}
			}
		}
		return found, false
	}
	constructor, ok := routeUnparen(sel.X).(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	decl, external := directSetupDeclaration(files, pkg, file, constructor)
	if external || decl == nil || decl.Type.Results == nil || len(decl.Type.Results.List) != 1 {
		return nil, false
	}
	pointer, ok := routeUnparen(decl.Type.Results.List[0].Type).(*ast.StarExpr)
	if !ok {
		return nil, false
	}
	typ, ok := routeUnparen(pointer.X).(*ast.Ident)
	if !ok {
		return nil, false
	}
	owner, ok := routeUnparen(constructor.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	alias, ok := routeUnparen(owner.X).(*ast.Ident)
	if !ok {
		return nil, false
	}
	dir := strings.TrimPrefix(routeImport(file, alias.Name), "github.com/PRO-Robotech/kaname/")
	return routeMethodIn(files, dir, typ.Name, sel.Sel.Name), false
}

// Register must forward the validated tuple and the row from the same request.
func directSignedEntryProof(file *ast.File) bool {
	register := routeMethod(file, "RegisterResourceUseCase", "Register")
	if register == nil {
		return false
	}
	ctx := directParameterName(register, 0)
	input := directParameterName(register, 1)
	if ctx == "" || input == "" || routeLocalBindings(register)[ctx] != 1 || routeLocalBindings(register)[input] != 1 {
		return false
	}
	receiver := routeReceiver(register)
	start := directUniqueImmediateCall(register.Body, receiver, "emit")
	return routeLocalBindings(register)["initialAccessLabels"] == 2 && directCallCount(register, receiver, "emit") == 1 && start != nil && len(start.Args) == 5 &&
		routeIdent(start.Args[0], ctx) && routeIdent(start.Args[3], "true") &&
		routeIdent(start.Args[4], "initialAccessLabels") && directRegistrationRow(file, register, start, input)
}

func directSignedDispatchProof(usecase, decision *ast.File) bool {
	const typ = "RegisterResourceUseCase"
	emit := routeMethod(usecase, typ, "emit")
	if emit == nil || !routeParameter(emit, "row", usecase, "github.com/PRO-Robotech/kaname/internal/service", "ResourceMirrorRow") ||
		!routeParameter(emit, "write", usecase, "", "bool") || !directValueBinding(emit, "row") || !directValueBinding(emit, "write") {
		return false
	}
	counts := routeLocalBindings(emit)
	if counts["action"] != 2 || !directValueBinding(emit, "ctx") || !directValueBinding(emit, "t") ||
		!directValueBinding(emit, "initialAccessLabels") {
		return false
	}
	const guard = `if len(initialAccessLabels) != 0 && (!write || !uc.CanRegisterInitialAccessLabels()) {
		return "", false, false, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Protected accessLabels writer unavailable")
	}`
	dispatchAt := childAuthorityStatementIndex(emit,
		"action := kanamerepo.ResourceDecisionUnregister",
		"if write { action = kanamerepo.ResourceDecisionRegister }")
	if dispatchAt < 1 || !childAuthoritySame(emit.Body.List[0], guard) {
		return false
	}
	for _, statement := range emit.Body.List[1:dispatchAt] {
		if !directProductionPrefix(statement, "write") {
			return false
		}
	}
	bind := routeMethod(decision, typ, "WithResourceDecisionRunner")
	require := routeMethod(decision, typ, "RequireSignedResourceDecisions")
	run := routeMethod(decision, "resourceDecisionRoute", "run")
	return childAuthorityStatementIndex(bind,
		`if uc == nil { return errors.New("resource registrar is absent") }`,
		"uc.resourceDecision = &resourceDecisionRoute{runner: runner}",
		"return uc.resourceDecision.validate()",
	) == 0 && childAuthorityStatementIndex(require,
		"uc.signedResourceDecisionsRequired = true", "return uc",
	) == 0 && routeLocalBindings(run)["ctx"] == 1 && routeLocalBindings(run)["in"] == 1 &&
		childAuthorityStatementIndex(run,
			`if r.runner == nil { return kaname.ResourceDecisionResult{}, iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable") }`,
			"result, err := r.runner.RunResourceDecision(ctx, in.Snapshot())",
		) == 0
}

func directParameterName(fn *ast.FuncDecl, index int) string {
	if fn == nil || fn.Type.Params == nil {
		return ""
	}
	at := 0
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if at == index {
				return name.Name
			}
			at++
		}
	}
	return ""
}

func directValueBinding(fn *ast.FuncDecl, name string) bool {
	return routeLocalBindings(fn)[name] == 1 && !routeAny(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.UnaryExpr:
			return node.Op == token.AND && routeAddressOfBinding(node.X, name)
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if routeExprHasName(lhs, name) {
					return true
				}
			}
		}
		return false
	})
}

func directReceiverCall(call *ast.CallExpr, receiver, method string) bool {
	owner, field, nested := strings.Cut(receiver, ".")
	if nested {
		return routeNestedSelector(call.Fun, owner, field, method)
	}
	return routeSelector(call.Fun, receiver, method)
}

func directCallCount(fn *ast.FuncDecl, receiver, method string) int {
	count := 0
	routeAnyCall(fn.Body, func(c *ast.CallExpr) bool {
		if directReceiverCall(c, receiver, method) {
			count++
		}
		return false
	})
	return count
}

// Вызов находится только в непосредственном assignment либо if-init.
// Call в условной ветви, closure, другом цикле или строке не подходит.
func directUniqueImmediateCall(body *ast.BlockStmt, receiver, method string) *ast.CallExpr {
	for _, stmt := range body.List {
		candidate := stmt
		if branch, ok := stmt.(*ast.IfStmt); ok {
			candidate = branch.Init
		}
		if a, ok := candidate.(*ast.AssignStmt); ok && len(a.Rhs) == 1 {
			if c, ok := routeUnparen(a.Rhs[0]).(*ast.CallExpr); ok && directReceiverCall(c, receiver, method) {
				return c
			}
		}
		if !directRegistrationLabels(stmt) && !directProductionPrefix(stmt, "") {
			return nil
		}
	}
	return nil
}

// В product-пути остаются его обычные отказы на неизвестных входах. При этом
// заведомо истинный guard и ранний безусловный выход не прячут мёртвый call.
func directProductionPrefix(stmt ast.Stmt, truth string) bool {
	if branch, ok := stmt.(*ast.IfStmt); ok {
		if branch.Init != nil && !directProductionPrefix(branch.Init, truth) {
			return false
		}
		// Вычисление Cond предшествует выбору ветви. Поглощающий bool operand
		// не стирает terminal/closure; даже short-circuited closure закрываем
		// консервативно, без отдельного анализа её достижимости.
		if directStops(&ast.ExprStmt{X: branch.Cond}) {
			return false
		}
		value, known := directBool(branch.Cond, truth)
		if !known {
			// Неизвестное выражение с фиксированным write не объявляем
			// динамической предпосылкой. Нужна хотя бы одна продолжающая ветвь.
			if (truth != "" && routeExprHasName(branch.Cond, truth)) || !directDynamicGuard(branch.Cond) || routeAny(branch, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CallExpr:
					return directTerminalCall(node)
				case *ast.FuncLit, *ast.BranchStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.LabeledStmt:
					return true
				}
				return false
			}) {
				return false
			}
			thenContinues := directProductionPrefix(branch.Body, truth)
			elseContinues := branch.Else == nil || directProductionPrefix(branch.Else, truth)
			return thenContinues || elseContinues
		}
		if value {
			for _, s := range branch.Body.List {
				if !directProductionPrefix(s, truth) {
					return false
				}
			}
			return true
		}
		return branch.Else == nil || directProductionPrefix(branch.Else, truth)
	}
	if block, ok := stmt.(*ast.BlockStmt); ok {
		for _, s := range block.List {
			if !directProductionPrefix(s, truth) {
				return false
			}
		}
		return true
	}
	// Отложенная уборка не является свидетельством. Сохранность receiver и
	// отсутствие записи/адреса write/row проверены отдельно по всему телу.
	if _, ok := stmt.(*ast.DeferStmt); ok {
		return true
	}
	return !directStops(stmt)
}

// true/false обозначают предобъявленные константы только при отсутствии
// локальной или пакетной подмены. Неизвестное связывание не вычисляем.
func directBooleanLiteralsUnshadowed(file *ast.File) bool {
	return directPredeclaredNamesUnshadowed(file, "true", "false", "nil")
}

func directPredeclaredNamesUnshadowed(file *ast.File, names ...string) bool {
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && slices.Contains(names, d.Name.Name) {
				return false
			}
			bindings := routeLocalBindings(d)
			for _, name := range names {
				if bindings[name] != 0 {
					return false
				}
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					for _, id := range s.Names {
						if slices.Contains(names, id.Name) {
							return false
						}
					}
				case *ast.TypeSpec:
					if slices.Contains(names, s.Name.Name) {
						return false
					}
				}
			}
		}
	}
	return true
}

// Неподдержанный naked bool/сравнение с bool literal может быть alias write.
// Обычные nil/error, строковые и доменные call guards остаются предусловиями.
func directDynamicGuard(expr ast.Expr) bool {
	switch e := routeUnparen(expr).(type) {
	case *ast.BinaryExpr:
		if e.Op == token.LAND || e.Op == token.LOR {
			return directDynamicGuard(e.X) && directDynamicGuard(e.Y)
		}
		if e.Op != token.EQL && e.Op != token.NEQ {
			return false
		}
		if routeIdent(e.X, "true") || routeIdent(e.X, "false") || routeIdent(e.Y, "true") || routeIdent(e.Y, "false") {
			return false
		}
		// Поддержанные сравнения динамического входа — с nil/пустой строкой.
		// x==x, арифметику и произвольные constant comparisons не угадываем.
		boundary := func(value ast.Expr) bool {
			if routeIdent(value, "nil") {
				return true
			}
			literal, ok := routeUnparen(value).(*ast.BasicLit)
			return ok && literal.Kind == token.STRING && literal.Value == `""`
		}
		return boundary(e.X) != boundary(e.Y)
	case *ast.CallExpr:
		_, selector := routeUnparen(e.Fun).(*ast.SelectorExpr)
		return selector
	case *ast.UnaryExpr:
		return e.Op == token.NOT && directDynamicGuard(e.X)
	}
	return false
}

func directBool(expr ast.Expr, truth string) (bool, bool) {
	if routeIdent(expr, "true") || (truth != "" && routeIdent(expr, truth)) {
		return true, true
	}
	if routeIdent(expr, "false") {
		return false, true
	}
	if u, ok := routeUnparen(expr).(*ast.UnaryExpr); ok && u.Op == token.NOT {
		v, k := directBool(u.X, truth)
		return !v, k
	}
	if b, ok := routeUnparen(expr).(*ast.BinaryExpr); ok {
		x, xKnown := directBool(b.X, truth)
		y, yKnown := directBool(b.Y, truth)
		switch b.Op {
		case token.EQL:
			return x == y, xKnown && yKnown
		case token.NEQ:
			return x != y, xKnown && yKnown
		case token.LAND:
			if (xKnown && !x) || (yKnown && !y) {
				return false, true
			}
			return x && y, xKnown && yKnown
		case token.LOR:
			if (xKnown && x) || (yKnown && y) {
				return true, true
			}
			return x || y, xKnown && yKnown
		}
	}
	return false, false
}

func directPositiveLoop(file *ast.File, fn *ast.FuncDecl, loop *ast.ForStmt) bool {
	init, ok := loop.Init.(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return false
	}
	counter, ok := routeUnparen(init.Lhs[0]).(*ast.Ident)
	if !ok {
		return false
	}
	zero, ok := routeUnparen(init.Rhs[0]).(*ast.BasicLit)
	if !ok || zero.Kind != token.INT || zero.Value != "0" {
		return false
	}
	cond, ok := routeUnparen(loop.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.LSS || !routeIdent(cond.X, counter.Name) {
		return false
	}
	post, ok := loop.Post.(*ast.IncDecStmt)
	if !ok || post.Tok != token.INC || !routeIdent(post.X, counter.Name) {
		return false
	}
	value := cond.Y
	if id, ok := routeUnparen(value).(*ast.Ident); ok {
		found := 0
		for _, d := range file.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok || len(v.Names) != 1 || len(v.Values) != 1 || v.Names[0].Name != id.Name {
					continue
				}
				found++
				value = v.Values[0]
			}
		}
		if found != 1 {
			return false
		}
		// Локальная подмена package constant не наследует его значение.
		if routeLocalBindings(fn)[id.Name] != 0 {
			return false
		}
	}
	number, ok := routeUnparen(value).(*ast.BasicLit)
	if !ok || number.Kind != token.INT {
		return false
	}
	n, err := strconv.ParseInt(number.Value, 0, 64)
	return err == nil && n > 0
}

// Validation of request-supplied access labels may reject a registration.
func directRegistrationLabels(stmt ast.Stmt) bool {
	return childAuthoritySame(stmt, `if values := in.GetAccessLabels(); len(values) != 0 {
		initialAccessLabels = make(domain.Labels, len(values))
		for key, value := range values {
			initialAccessLabels[domain.LabelKey(key)] = domain.LabelVal(value)
		}
		if err := initialAccessLabels.Validate(); err != nil {
			return shared.InvalidArg("access_labels", err.Error())
		}
		if t.isPureGrant() {
			return shared.InvalidArg("access_labels", "requires resource registration")
		}
		if version.IsZero() || in.GetSourceVersion().CheckValid() != nil {
			return shared.InvalidArg("source_version", "valid timestamp required for protected resource registration")
		}
	}`)
}

// Начальная строка зеркала берётся именно из разобранного registerInput.
// Это закрытая форма существующего конструктора строки, без сравнения файла
// целиком и без разрешения передать вместо row другой локальный объект.
func directRegistrationRow(file *ast.File, fn *ast.FuncDecl, call *ast.CallExpr, input string) bool {
	tuple, ok := routeUnparen(call.Args[1]).(*ast.Ident)
	row, rok := routeUnparen(call.Args[2]).(*ast.CompositeLit)
	if !ok || !rok || !routeType(file, row.Type, "github.com/PRO-Robotech/kaname/internal/service", "ResourceMirrorRow") || len(row.Elts) != 7 {
		return false
	}
	counts := routeLocalBindings(fn)
	if counts[tuple.Name] != 1 || counts["validateTuple"] != 0 || counts["sourceVersion"] != 0 {
		return false
	}
	tupleBound := false
	objectType, objectID, labels, version := "", "", "", ""
	for _, stmt := range fn.Body.List {
		if stmt.Pos() >= call.Pos() {
			break
		}
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Rhs) != 1 {
			continue
		}
		c, ok := routeUnparen(a.Rhs[0]).(*ast.CallExpr)
		if !ok {
			continue
		}
		if len(a.Lhs) == 2 && routeIdent(a.Lhs[0], tuple.Name) && routeIdent(c.Fun, "validateTuple") && len(c.Args) == 1 && routeIdent(c.Args[0], input) {
			tupleBound = true
		}
		if len(a.Lhs) == 2 && routeSelector(c.Fun, tuple.Name, "splitObject") && len(c.Args) == 0 {
			first, fok := a.Lhs[0].(*ast.Ident)
			second, sok := a.Lhs[1].(*ast.Ident)
			if fok && sok {
				objectType, objectID = first.Name, second.Name
			}
		}
		if len(a.Lhs) == 1 && routeIdent(c.Fun, "sourceVersion") && len(c.Args) == 1 && routeIdent(c.Args[0], input) {
			if id, ok := a.Lhs[0].(*ast.Ident); ok {
				version = id.Name
			}
		}
		if len(a.Lhs) == 1 && routeSelector(c.Fun, input, "GetLabels") && len(c.Args) == 0 {
			if id, ok := a.Lhs[0].(*ast.Ident); ok {
				labels = id.Name
			}
		}
	}
	if !tupleBound || objectType == "" || objectID == "" || labels == "" || version == "" || counts[version] != 1 || counts[objectType] != 1 || counts[objectID] != 1 || counts[labels] != 1 {
		return false
	}
	seen := map[string]bool{}
	for _, element := range row.Elts {
		kv, ok := element.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || seen[key.Name] {
			return false
		}
		seen[key.Name] = true
		switch key.Name {
		case "ObjectType":
			if !routeIdent(kv.Value, objectType) {
				return false
			}
		case "ObjectID":
			if !routeIdent(kv.Value, objectID) {
				return false
			}
		case "Labels":
			if !routeIdent(kv.Value, labels) {
				return false
			}
		case "SourceVersion":
			if !routeIdent(kv.Value, version) {
				return false
			}
		default:
			getter := map[string]string{"ParentProjectID": "GetParentProjectId", "ParentAccountID": "GetParentAccountId", "ParentChain": "GetParentChain"}[key.Name]
			c, ok := routeUnparen(kv.Value).(*ast.CallExpr)
			if getter == "" || !ok || !routeSelector(c.Fun, input, getter) || len(c.Args) != 0 {
				return false
			}
		}
	}
	return true
}
