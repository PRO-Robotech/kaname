// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/treecorpus"
	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
	"github.com/stretchr/testify/require"
)

func directRouteCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	root, prefix := platformtree.RequireCorpus(t)
	root = filepath.Join(root, filepath.FromSlash(prefix))
	paths, err := treecorpus.UnderWithSuffix(root, ".go")
	require.NoError(t, err)
	corpus := map[string][]byte{}
	for _, p := range paths {
		rel, err := filepath.Rel(root, p)
		require.NoError(t, err)
		body, err := os.ReadFile(p)
		require.NoError(t, err)
		corpus[filepath.ToSlash(rel)] = body
	}
	rel := check.CensusDirectProducerMigrationPath
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	require.NoError(t, err)
	corpus[rel] = body
	return corpus
}

// Близнец использует настоящий production-путь; меняется только вход распознавателя.
const directParticipantPackage = "internal/repo/kaname/pg/pg_test"
const unsignedDirectPackage = "internal/apps/kaname/api/access_binding/publicreadmodule/publicreadmodule_test"

func directRouteFixture(corpus map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range corpus {
		if !strings.HasSuffix(p, "_test.go") {
			out[p] = b
		}
	}
	out["fixture/world_test.go"] = []byte(`package fixture
import (
 "testing"
 app "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
 pg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
 api "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)
type world struct { reg *app.RegisterResourceUseCase }
func newWorld(t *testing.T) *world {
 w := &world{}
 w.reg = app.NewRegisterResourceUseCase(nil,nil,nil,nil,nil,nil,nil,nil)
 runner, runnerErr := pg.NewResourceDecisionRunner(nil,nil,nil,nil)
 if runnerErr != nil { t.Fatal(runnerErr) }
 w.reg.RequireSignedResourceDecisions()
 if failure := w.reg.WithResourceDecisionRunner(runner); failure != nil { t.Fatal(failure) }
 w.seed()
 return w
}
func(w *world) seed() { if err := w.reg.Register(nil,&api.RegisterResourceRequest{}); err != nil { panic(err) } }
func TestWorld(t *testing.T) { w := newWorld(t); _ = w }
func setup() error { return nil }
func setupPair() (int,error) { return 0,nil }
func referencePair(t *testing.T) (int,*testing.T) { return 0,t }
func referenceFirst(t *testing.T) (*testing.T,error) { return t,nil }
`)
	return out
}

func TestCensusDirectProducerRouteControls(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	producers, count, err := census.Direct(corpus)
	require.NoError(t, err)
	require.Positive(t, count)
	require.True(t, producers[directParticipantPackage], "реальная фикстура создаёт объект через установленный подписанный runner")
	require.False(t, producers[unsignedDirectPackage], "newP2 использует отдельный неподписанный путь отката")
	// RPC остаётся отдельным доказательством: direct path не зависит от регистрации сервера.
	fixture := directRouteFixture(corpus)
	producers, count, err = census.Direct(fixture)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, map[string]bool{"fixture/fixture": true}, producers)
	for _, tc := range []struct{ name, old, replacement string }{
		{"чужой constructor", "app.NewRegisterResourceUseCase(", "app.NewOtherUseCase("},
		{"чужой import", "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam", "example.invalid/internal_iam"},
		{"чужой runner", "pg.NewResourceDecisionRunner(", "pg.NewOtherRunner("},
		{"runner import подменён", "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg", "example.invalid/pg"},
		{"поле другого типа", "reg *app.RegisterResourceUseCase", "reg *app.OtherUseCase"},
		{"перезапись поля", "w.seed()", "w.reg = nil; w.seed()"},
		{"перезапись runner", "w.reg.RequireSignedResourceDecisions()", "runner = nil; w.reg.RequireSignedResourceDecisions()"},
		{"другой runner", "WithResourceDecisionRunner(runner)", "WithResourceDecisionRunner(otherRunner)"},
		{"другой use-case при настройке runner", "w.reg.WithResourceDecisionRunner", "other.reg.WithResourceDecisionRunner"},
		{"потеря обязательного runner", "w.reg.RequireSignedResourceDecisions()", "_ = 0"},
		{"настройка runner в dead branch", "w.reg.RequireSignedResourceDecisions()", "if false { w.reg.RequireSignedResourceDecisions() }"},
		{"настройка runner в goroutine", "w.reg.RequireSignedResourceDecisions()", "go w.reg.RequireSignedResourceDecisions()"},
		{"настройка runner в defer", "w.reg.RequireSignedResourceDecisions()", "defer w.reg.RequireSignedResourceDecisions()"},
		{"замена runner после настройки", "w.seed()", "w.reg.WithResourceDecisionRunner(nil); w.seed()"},
		{"перезапись world", "w.seed()", "w = &world{}; w.seed()"},
		{"повторное short declaration", "w.seed()", "w := &world{}; w.seed()"},
		{"shadow world во вложенной области", "w.seed()", "{w := &world{}; _ = w}; w.seed()"},
		{"перезапись через указатель", "w.seed()", "*w = world{}; w.seed()"},
		{"alias world", "w.seed()", "other := w; other.reg = nil; w.seed()"},
		{"скрытая запись через dereference", "w.seed()", "(*w).reg = nil; w.seed()"},
		{"method value", "w.seed()", "seed := w.seed; seed()"},
		{"helper возвращает alias world", "func(w *world) seed() {", "func(w *world) seed() *world { return w;"},
		{"рекурсивный helper", "if err := w.reg.Register", "w.seed(); if err := w.reg.Register"},
		{"ранний panic", "w.seed()", `panic("stop"); w.seed()`},
		{"panic перед constructor", "w := &world{}", `panic("stop"); w := &world{}`},
		{"цикл перед constructor", "w := &world{}", "for {}; w := &world{}"},
		{"escape поля", "w.seed()", "change(w.reg); w.seed()"},
		{"escape world", "w.seed()", "change(w); w.seed()"},
		{"теневой alias", "w := &world{}", "app := fakePackage{}; w := &world{}"},
		{"нет вызова producer", "w.reg.Register(nil,", "w.reg.Other(nil,"},
		{"helper не вызван", "w.seed()", "_ = w"},
		{"helper только в ветке", "w.seed()", "if false { w.seed() }"},
		{"helper только в closure", "w.seed()", "unused := func(){ w.seed() }; _ = unused"},
		{"helper только после return", "w.seed()\n return w", "return w; w.seed()"},
		{"Test не вызывает factory", "w := newWorld(t)", "w := &world{}"},
		{"вызов только в мёртвой функции", "func TestWorld(", "func unusedWorld("},
		{"Test только в ветке", "w := newWorld(t); _ = w", "if false { w := newWorld(t); _ = w }"},
		{"Test после return", "w := newWorld(t); _ = w", "return; w := newWorld(t); _ = w"},
		{"Test после условного return", "w := newWorld(t); _ = w", "if true { return }; w := newWorld(t); _ = w"},
		{"Test после Skip", "w := newWorld(t); _ = w", "t.SkipNow(); w := newWorld(t); _ = w"},
		{"Test в closure", "w := newWorld(t); _ = w", "unused := func(){w := newWorld(t); _ = w}; _ = unused"},
		{"теневой factory", "w := newWorld(t)", "newWorld := fakeFactory; w := newWorld(t)"},
		{"не тот возвращённый world", "return w", "return &world{}"},
		{"метод сбрасывает поле", "if err := w.reg.Register", "w.reg=nil; if err := w.reg.Register"},
		{"метод только в строке", "if err := w.reg.Register(nil,&api.RegisterResourceRequest{}); err != nil { panic(err) }", "_ = `w.reg.Register(nil,&api.RegisterResourceRequest{})`"},
		{"метод только в комментарии", "if err := w.reg.Register(nil,&api.RegisterResourceRequest{}); err != nil { panic(err) }", "/* w.reg.Register(nil,&api.RegisterResourceRequest{}) */"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			source := string(copy["fixture/world_test.go"])
			require.Equal(t, 1, strings.Count(source, tc.old), "одно место мутации")
			copy["fixture/world_test.go"] = []byte(strings.Replace(source, tc.old, tc.replacement, 1))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			require.Zero(t, n)
			require.Empty(t, got)
		})
	}
	t.Run("соседний пакет не даёт producer", func(t *testing.T) {
		copy := directRouteFixture(corpus)
		source := string(copy["fixture/world_test.go"])
		source = strings.Replace(source, "func TestWorld(t *testing.T) { w := newWorld(t); _ = w }", "", 1)
		copy["fixture/world_test.go"] = []byte(source)
		copy["other/world_test.go"] = []byte(`package fixture; import "testing"; func TestWorld(t *testing.T){w:=newWorld(t);_=w}`)
		got, n, err := census.Direct(copy)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Empty(t, got)
	})
	t.Run("пустой корпус", func(t *testing.T) {
		got, n, err := census.Direct(map[string][]byte{})
		require.Error(t, err)
		require.Zero(t, n)
		require.Empty(t, got)
	})
	t.Run("RPC registration не prerequisite direct пути", func(t *testing.T) {
		copy := directRouteFixture(corpus)
		delete(copy, "cmd/kaname/grpc_register.go")
		got, n, err := census.Direct(copy)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.True(t, got["fixture/fixture"])
	})
}

func TestCensusDirectParticipantFixture(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	const file = "internal/repo/kaname/pg/resource_object_participant_integration_test.go"
	// Keep the actual PG witness and its constructor. Other tests in that
	// package cannot supply an independent witness for these mutations.
	fixture := directRouteFixture(corpus)
	delete(fixture, "fixture/world_test.go")
	fixture[file] = corpus[file]
	const wiring = "internal/repo/kaname/pg/reconcile_rules_t31_iam_integration_test.go"
	const pools = "internal/repo/kaname/pg/writer_protocol_integration_test.go"
	fixture[wiring], fixture[pools] = corpus[wiring], corpus[pools]
	producers, count, err := census.Direct(fixture)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, map[string]bool{directParticipantPackage: true}, producers)

	for _, tc := range []struct{ name, file, receiver, function, old, replacement string }{
		{"wrong runner", file, "resourceParticipantFixture", "signedUC", "uc.WithResourceDecisionRunner(runner)", "uc.WithResourceDecisionRunner(nil)"},
		{"runner installed on another UC", file, "resourceParticipantFixture", "signedUC", "uc.WithResourceDecisionRunner(runner)", "other.WithResourceDecisionRunner(runner)"},
		{"runner setup exits early", file, "resourceParticipantFixture", "signedUC", "runner, err := kanamepg.NewResourceDecisionRunner", "return nil, nil; runner, err := kanamepg.NewResourceDecisionRunner"},
		{"registration exits early", file, "", "TestResourceParticipantActualRegisterUpdateUnregister", "uc, executor := f.signedUC(t, nil)", "return; uc, executor := f.signedUC(t, nil)"},
		{"different UC registers", file, "", "TestResourceParticipantActualRegisterUpdateUnregister", "uc.Register(f.ctx, f.request(id, version, true))", "other.Register(f.ctx, f.request(id, version, true))"},
		{"request is for a different object", file, "resourceParticipantFixture", "request", `"vpc_network:" + id`, `"vpc_network:other"`},
		{"projection helper is a no-op", file, "resourceParticipantFixture", "assertRegistrationProjection", "t.Helper()", "return; t.Helper()"},
		{"projection helper reads a different object", file, "resourceParticipantFixture", "assertRegistrationProjection", "id, version, f.scene.Project", `"other", version, f.scene.Project`},
		{"projection helper reads the runtime pool", file, "resourceParticipantFixture", "assertRegistrationProjection", "f.r.admin.QueryRow", "f.r.runtime.QueryRow"},
		{"projection helper reads another version", file, "resourceParticipantFixture", "assertRegistrationProjection", "id, version, f.scene.Project", "id, time.Time{}, f.scene.Project"},
		{"projection helper reverses the chain", file, "resourceParticipantFixture", "assertRegistrationProjection", "ORDER BY depth)", "ORDER BY depth DESC)"},
		{"fixture swaps the admin pool before returning", file, "", "newResourceParticipantFixtureWithGrant",
			"return resourceParticipantFixture{r,", "r.admin = r.runtime; return resourceParticipantFixture{r,"},
		{"rig swaps the admin pool before returning", pools, "", "writerProtocolRigWithRuntimeGrants",
			"return rig, owner", "rig.admin = runtime; return rig, owner"},
		{"rig returns a different fixture", pools, "", "writerProtocolRigWithRuntimeGrants",
			"return rig, owner", "return protocolRig{ctx, runtime, runtime, rig.repo, bundle, role, a, b}, owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := fixture[tc.file]
			defer func() { fixture[tc.file] = original }()
			fixture[tc.file] = []byte(mutateRouteFunction(t, tc.file, string(original), tc.receiver, tc.function, func(declaration string) string {
				require.Contains(t, declaration, tc.old)
				return strings.Replace(declaration, tc.old, tc.replacement, 1)
			}))
			got, count, err := census.Direct(fixture)
			require.NoError(t, err)
			require.Zero(t, count)
			require.Empty(t, got)
		})
	}
}

func TestCensusDirectParticipantOrdinarySQL(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	fixture := directRouteFixture(corpus)
	delete(fixture, "fixture/world_test.go")
	const participant = "internal/repo/kaname/pg/resource_object_participant_integration_test.go"
	const wiring = "internal/repo/kaname/pg/reconcile_rules_t31_iam_integration_test.go"
	const pools = "internal/repo/kaname/pg/writer_protocol_integration_test.go"
	fixture[participant], fixture[wiring], fixture[pools] = corpus[participant], corpus[wiring], corpus[pools]
	const body = "20261130090150_ordinary_registration_body.sql"
	const entry = "20261130090200_ordinary_registration_admission.sql"
	const custody = "20261130152100_cross_project_resource_reregistration.sql"
	const runtimeOID = "20261130152200_ordinary_registration_runtime_oid.sql"
	producers, count, err := census.Direct(fixture)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.True(t, producers[directParticipantPackage])
	for _, tc := range []struct{ name, file, old, replacement string }{
		{"entry delegates to the wrong routine", entry, "RETURN kaname._authority_ordinary_registration_body_v1(", "RETURN kaname.other_registration("},
		{"present only in a SQL comment", body, "INSERT INTO kaname.resource_registration_command(", "-- INSERT INTO kaname.resource_registration_command("},
		{"command reads a different object", body, "VALUES(dotted,identifier,input_command", "VALUES(dotted,'other',input_command"},
		{"returns before the command", body, "FOR ordinal IN 1..command_count LOOP", "RETURN result_value; FOR ordinal IN 1..command_count LOOP"},
		{"skips the command result check", body, "IF outcome.type_live IS DISTINCT FROM true", "IF false AND outcome.type_live IS DISTINCT FROM true"},
		{"certificate no longer supplies the catalog type", body, "dotted:=certificate->>'object_type';", "dotted:='vpc.other';"},
		{"certificate no longer supplies the object identity", body, "identifier:=certificate->>'object_id';", "identifier:='other';"},
		{"certificate no longer supplies the version", body, "version_value:=kaname._authority_resource_registration_version_v2(input_command->>'source_version');", "version_value:=transaction_timestamp();"},
		{"command inventory no longer controls the loop", body, "command_count:=jsonb_array_length(commands);", "command_count:=0;"},
		{"custody rewrite supplies a different identifier", custody, "$after$ custody:=manifest#", "$after$ identifier:='other'; custody:=manifest#"},
		{"OID rewrite supplies a different version", runtimeOID, "$after$ linked_runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1", "$after$ version_value:=transaction_timestamp(); linked_runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1"},
		{"OID rewrite reports the predecessor instead of the installed hash", runtimeOID,
			"'5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',\n   '9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9',",
			"'5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',\n   '5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			const rel = check.CensusDirectProducerMigrationPath
			original := copy[rel]
			section := migrations.RegistryDeliveryUpSection(original, tc.file)
			require.NotEmpty(t, section)
			require.Equal(t, 1, bytes.Count(section, []byte(tc.old)))
			require.Equal(t, 1, bytes.Count(original, section), "source section %s", tc.file)
			start := bytes.Index(original, section)
			mutated := bytes.Replace(section, []byte(tc.old), []byte(tc.replacement), 1)
			copy[rel] = bytes.Join([][]byte{original[:start], mutated, original[start+len(section):]}, nil)
			producers, count, err := census.Direct(copy)
			require.NoError(t, err)
			require.Zero(t, count)
			require.Empty(t, producers)
		})
	}
}

func TestCensusDirectProducerPreparedRowReferences(t *testing.T) {
	var census check.ProducerSourceCache
	const prepare = "internal/repo/kaname/pg/resource_registration_prepare.go"
	fixture := directRouteFixture(directRouteCorpus(t))
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, change string
		admitted     bool
	}{
		{"clear prepared labels", "clear(prepared.row.Labels)", false},
		{"delete a prepared label", `delete(prepared.row.Labels, "visible")`, false},
		{"delete from a map alias", `labels := prepared.row.Labels; delete(labels, "visible")`, false},
		{"range writes a map entry", `for _, prepared.row.Labels["visible"] = range prepared.row.Labels { break }`, false},
		{"clear through a shallow row copy", "row := prepared.row; clear(row.Labels)", false},
		{"clear through an alias to the preparation", "alias := prepared; clear(alias.row.Labels)", false},
		{"read a label from the prepared row", `_ = prepared.row.Labels["visible"]`, true},
		{"read scalar copies through iteration", "for _, label := range prepared.row.Labels { _ = label }", true},
		{"clear an independent copy", "labels := maps.Clone(prepared.row.Labels); clear(labels)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			source := mutateRouteFunction(t, prepare, string(copy[prepare]), "", "prepareResourceRegistration", func(declaration string) string {
				const last = "return prepared, nil"
				require.Equal(t, 1, strings.Count(declaration, last))
				return strings.Replace(declaration, last, tc.change+"; "+last, 1)
			})
			if strings.Contains(tc.change, "maps.Clone") {
				source = strings.Replace(source, "import (", "import (\n\t\"maps\"", 1)
			}
			copy[prepare] = []byte(source)
			producers, count, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, count)
				require.True(t, producers["fixture/fixture"])
			} else {
				require.Zero(t, count)
				require.Empty(t, producers)
			}
		})
	}
}

func TestCensusDirectProducerProductionEdges(t *testing.T) {
	var census check.ProducerSourceCache
	fixture := directRouteFixture(directRouteCorpus(t))
	requireDirectFixture(t, fixture)
	for _, tc := range []struct{ name, path, old, replacement string }{
		{"prepared registration не зовёт emitter", "internal/repo/kaname/pg/resource_registration_executor.go", "NewResourceMirrorEmitter().UpsertTx(ctx,", "NewOtherEmitter().UpsertTx(ctx,"},
		{"Register не зовёт свой helper", "internal/apps/kaname/api/internal_iam/register_resource.go", "uc.emit(ctx,", "uc.otherEmit(ctx,"},
		{"constructor создает другой runner", "internal/repo/kaname/pg/resource_decision_runner.go", "repo: repo, bundle: bundle, gate: gate, facts: facts", "repo: nil, bundle: bundle, gate: gate, facts: facts"},
		{"adapter не зовёт нижнего производителя", "internal/repo/kaname/pg/resource_mirror_emitter.go", "resource_mirror.UpsertTx(ctx,", "resource_mirror.Other(ctx,"},
		{"preparation replaces the signed object ID", "internal/repo/kaname/pg/resource_registration_prepare.go", "prepared.row.ObjectType = selected.identity.Dotted", "prepared.row.ObjectType = selected.identity.Dotted; prepared.row.ObjectID = \"other\""},
		{"preparation replaces the signed version after parent derivation", "internal/repo/kaname/pg/resource_registration_prepare.go", "prepared.row.ParentAccountID = prepared.hierarchies[0].AccountID", "prepared.row.ParentAccountID = prepared.hierarchies[0].AccountID; prepared.row.SourceVersion = time.Time{}"},
		{"stage overwrites the prepared row version", "internal/repo/kaname/pg/resource_registration_stage.go", "out := &resourceRegistrationStage{registration: registration, source: source}", "out := &resourceRegistrationStage{registration: registration, source: source}; registration.row.SourceVersion = time.Time{}"},
		{"installation capture passes the prepared row instead of its coordinate", "internal/repo/kaname/pg/resource_registration_stage.go", "budget, registration.initialRegistrationPoint())", "budget, registration)"},
		{"installation coordinate accessor mutates the row", "internal/repo/kaname/pg/resource_registration_initial_scope.go",
			"return &registrationInitialPoint{", "clear(p.row.Labels); return &registrationInitialPoint{"},
		{"installation coordinate accessor changes the object", "internal/repo/kaname/pg/resource_registration_initial_scope.go",
			"objectID: p.row.ObjectID,", `objectID: "other",`},
		{"clear labels through the staged preparation", "internal/repo/kaname/pg/resource_registration_stage.go",
			"return out, nil", "clear(out.registration.row.Labels); return out, nil"},
		{"clear labels through an alias to the stage", "internal/repo/kaname/pg/resource_registration_stage.go",
			"return out, nil", "alias := out; clear(alias.registration.row.Labels); return out, nil"},
		{"adapter возвращает другую реализацию", "internal/repo/kaname/pg/resource_mirror_emitter.go", "return &ResourceMirrorEmitter{}", "return &OtherEmitter{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			body := string(copy[tc.path])
			require.Contains(t, body, tc.old)
			copy[tc.path] = []byte(strings.ReplaceAll(body, tc.old, tc.replacement))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			require.Zero(t, n)
			require.Empty(t, got)
		})
	}
	// Законная форма сохраняет identity imports и связи при смене всех локальных имён.
	t.Run("локальные имена не являются allowlist", func(t *testing.T) {
		copy := maps.Clone(fixture)
		copy["fixture/world_test.go"] = []byte(strings.NewReplacer(
			"app ", "iamapp ", "app.", "iamapp.", "world", "scene", "newWorld", "buildScene",
			" reg ", " registrar ", ".reg ", ".registrar ", ".reg.", ".registrar.",
		).Replace(string(copy["fixture/world_test.go"])))
		got, n, err := census.Direct(copy)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.True(t, got["fixture/fixture"])
	})
	t.Run("RPC не получает разрешение от direct", func(t *testing.T) {
		copy := maps.Clone(fixture)
		direct, n, err := census.Direct(copy)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.True(t, direct["fixture/fixture"])
		delete(copy, check.CensusDirectProducerMigrationPath)
		rpc, n, err := census.RPC(copy)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Empty(t, rpc)
	})
}

// Проверяем исходный корпус до запуска мутаций, чтобы отрицательные результаты
// подтверждали потерю доказательства после изменения.
func requireDirectFixture(t *testing.T, corpus map[string][]byte) {
	t.Helper()
	got, n, err := check.CensusDirectProducers(corpus)
	require.NoError(t, err)
	require.Equal(t, 1, n, "lawful baseline до одно-фактного изменения")
	require.Equal(t, map[string]bool{"fixture/fixture": true}, got)
}

func TestCensusDirectProducerDecisionConfiguration(t *testing.T) {
	var census check.ProducerSourceCache
	const uc = "internal/apps/kaname/api/internal_iam/register_resource.go"
	const decisions = "internal/apps/kaname/api/internal_iam/resource_decision.go"
	fixture := directRouteFixture(directRouteCorpus(t))
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, file, receiver, function, old, replacement string
	}{
		{"Register сбрасывает runner", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "uc.resourceDecision = nil; t, err := validateTuple(in)"},
		{"Register снимает обязательный runner", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "uc.signedResourceDecisionsRequired = false; t, err := validateTuple(in)"},
		{"setter привязывает другой runner", decisions, "RegisterResourceUseCase", "WithResourceDecisionRunner", "runner: runner", "runner: nil"},
		{"setter возвращается до привязки", decisions, "RegisterResourceUseCase", "WithResourceDecisionRunner", "uc.resourceDecision = ", "return nil; uc.resourceDecision = "},
		{"runner требуется после раннего выхода", decisions, "RegisterResourceUseCase", "RequireSignedResourceDecisions", "uc.signedResourceDecisionsRequired = true", "return uc; uc.signedResourceDecisionsRequired = true"},
		{"runner только в dead branch", decisions, "resourceDecisionRoute", "run", "result, err := r.runner.RunResourceDecision(ctx, in.Snapshot())", "if false { _, _ = r.runner.RunResourceDecision(ctx, in.Snapshot()) }; result, err := kaname.ResourceDecisionResult{}, error(nil)"},
		{"подмена route в guard", uc, "RegisterResourceUseCase", "emit", "uc.resourceDecisionFor(action, false); decision != nil", "uc.resourceDecisionFor(action, false); decision == nil"},
		{"иной action в route", uc, "RegisterResourceUseCase", "emit", "uc.resourceDecisionFor(action, false)", "uc.resourceDecisionFor(kanamerepo.ResourceDecisionUnregister, false)"},
		{"выход между action и dispatch", uc, "RegisterResourceUseCase", "emit", "if decision := uc.resourceDecisionFor", "return \"\", false, false, nil; if decision := uc.resourceDecisionFor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			copy[tc.file] = []byte(mutateRouteFunction(t, tc.file, string(copy[tc.file]), tc.receiver, tc.function, func(declaration string) string {
				require.Equal(t, 1, strings.Count(declaration, tc.old))
				return strings.Replace(declaration, tc.old, tc.replacement, 1)
			}))
			got, count, err := census.Direct(copy)
			require.NoError(t, err)
			require.Zero(t, count)
			require.Empty(t, got)
		})
	}
}

func TestCensusDirectProducerTerminalBranches(t *testing.T) {
	var census check.ProducerSourceCache
	fixture := directRouteFixture(directRouteCorpus(t))
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, old, replacement string
		admitted               bool
	}{
		{"F1 единственное initial declaration", "w := &world{}", "w := (&world{})", true},
		{"F3 terminal argument перед factory", "w := newWorld(t)", "w := choose(panic(1), newWorld(t))", false},
		{"F3 terminal argument перед Register", "w.reg.Register(nil,", "w.reg.Register(panic(1),", false},
		{"F3 closure argument перед Register", "w.reg.Register(nil,", "w.reg.Register(func(){panic(1)}(),", false},
		{"F3 conditional SkipNow перед factory", "w := newWorld(t)", "if true { t.SkipNow() }; w := newWorld(t)", false},
		{"F3 conditional Fatal перед factory", "w := newWorld(t)", `if true { t.Fatal("stop") }; w := newWorld(t)`, false},
		{"F3 conditional panic перед factory", "w := newWorld(t)", `if true { panic("stop") }; w := newWorld(t)`, false},
		{"F3 conditional FailNow перед factory", "w := newWorld(t)", "if true { t.FailNow() }; w := newWorld(t)", false},
		{"F3 conditional Goexit перед factory", "w := newWorld(t)", "if true { runtime.Goexit() }; w := newWorld(t)", false},
		{"F3 block terminal перед factory", "w := newWorld(t)", "{ t.SkipNow() }; w := newWorld(t)", false},
		{"F3 invoked closure terminal", "w := newWorld(t)", "func(){t.SkipNow()}(); w := newWorld(t)", false},
		{"F3 branch invoked closure", "w := newWorld(t)", "if true {func(){t.SkipNow()}()}; w := newWorld(t)", false},
		{"F3 неизвестный terminal guard", "w := newWorld(t)", "if condition {t.SkipNow()}; w := newWorld(t)", false},
		{"F3 terminal перед constructor", "w := &world{}", `if true {t.Fatalf("stop")}; w := &world{}`, false},
		{"F3 conditional panic перед method", "w.seed()", `if true {panic("stop")}; w.seed()`, false},
		{"F3 conditional panic внутри method", "if err := w.reg.Register", `if true {panic("stop")}; if err := w.reg.Register`, false},
		{"F3 conditional return внутри method", "if err := w.reg.Register", "if true {return}; if err := w.reg.Register", false},
		{"F3 shadow false не делает terminal мёртвым", "w := newWorld(t)", "false := true; if false {t.SkipNow()}; w := newWorld(t)", false},
		{"F3 package false не делает terminal мёртвым", "func TestWorld(t *testing.T) {", "const false = true; func TestWorld(t *testing.T) {if false {t.SkipNow()};", false},
		{"F3 false Skip twin", "w := newWorld(t)", "if false {t.SkipNow()}; w := newWorld(t)", true},
		{"F3 false return twin", "w := newWorld(t)", "if false {return}; w := newWorld(t)", true},
		{"F3 false Fatal twin", "w := newWorld(t)", `if false {t.Fatal("stop")}; w := newWorld(t)`, true},
		{"F3 false panic twin", "w.seed()", `if false {panic("stop")}; w.seed()`, true},
		{"F3 production-shaped error guard", "w := &world{}", `err := setup(); if err != nil {t.Fatalf("setup: %v",err)}; w := &world{}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			source := string(copy["fixture/world_test.go"])
			require.Equal(t, 1, strings.Count(source, tc.old))
			copy["fixture/world_test.go"] = []byte(strings.Replace(source, tc.old, tc.replacement, 1))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, n)
				require.True(t, got["fixture/fixture"])
			} else {
				require.Zero(t, n)
				require.Empty(t, got)
			}
		})
	}
}

func TestCensusDirectProducerWriteIntent(t *testing.T) {
	var census check.ProducerSourceCache
	const uc = "internal/apps/kaname/api/internal_iam/register_resource.go"
	const executor = "internal/repo/kaname/pg/resource_registration_executor.go"
	const mirror = "internal/repo/kaname/pg/resource_mirror_emitter.go"
	const sql = "internal/repo/kaname/pg/resource_mirror/emitter.go"
	fixture := directRouteFixture(directRouteCorpus(t))
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, file, receiver, method, old, replacement string
		admitted                                       bool
	}{
		{"Register delete intent", uc, "RegisterResourceUseCase", "Register", "}, true, initialAccessLabels)", "}, false, initialAccessLabels)", false},
		{"shadowed true", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "true := false; t, err := validateTuple(in)", false},
		{"Register replaces object ID", uc, "RegisterResourceUseCase", "Register", "ObjectID:        objID,", "ObjectID:        otherID,", false},
		{"Register replaces source version", uc, "RegisterResourceUseCase", "Register", "SourceVersion:   version,", "SourceVersion:   otherVersion,", false},
		{"Register exits unconditionally", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "return nil; t, err := validateTuple(in)", false},
		{"Register exits on true", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "if true {return nil}; t, err := validateTuple(in)", false},
		{"Register false return", uc, "RegisterResourceUseCase", "Register", "t, err := validateTuple(in)", "if false {return nil}; t, err := validateTuple(in)", true},
		{"Register parenthesized true", uc, "RegisterResourceUseCase", "Register", "}, true, initialAccessLabels)", "}, (true), initialAccessLabels)", true},
		{"emit forwards a different row", uc, "RegisterResourceUseCase", "emit", "Mirror: row,", "Mirror: otherRow,", false},
		{"emit overwrites write", uc, "RegisterResourceUseCase", "emit", "action := kanamerepo.ResourceDecisionUnregister", "write = false; action := kanamerepo.ResourceDecisionUnregister", false},
		{"emit shadows write", uc, "RegisterResourceUseCase", "emit", "action := kanamerepo.ResourceDecisionUnregister", "{write := false; _ = write}; action := kanamerepo.ResourceDecisionUnregister", false},
		{"emit overwrites row fields", uc, "RegisterResourceUseCase", "emit", "action := kanamerepo.ResourceDecisionUnregister", "row.ObjectID = \"wrong\"; action := kanamerepo.ResourceDecisionUnregister", false},
		{"emit leaks address of row", uc, "RegisterResourceUseCase", "emit", "action := kanamerepo.ResourceDecisionUnregister", "overwrite(&row); action := kanamerepo.ResourceDecisionUnregister", false},
		{"emit leaks address of write", uc, "RegisterResourceUseCase", "emit", "action := kanamerepo.ResourceDecisionUnregister", "overwrite(&write); action := kanamerepo.ResourceDecisionUnregister", false},
		{"emit uses wrong parameter type", uc, "RegisterResourceUseCase", "emit", "write bool", "write string", false},
		{"prepared command uses wrong action", executor, "resourceRegistrationPreparation", "applyDirectCommand", "case \"mirror\":", "case \"other\":", false},
		{"prepared command uses wrong row", executor, "resourceRegistrationPreparation", "applyDirectCommand", "UpsertTx(ctx, tx, p.row)", "UpsertTx(ctx, tx, otherRow)", false},
		{"prepared command uses wrong transaction", executor, "resourceRegistrationPreparation", "applyDirectCommand", "UpsertTx(ctx, tx, p.row)", "UpsertTx(ctx, otherTx, p.row)", false},
		{"prepared command exits before mutation", executor, "resourceRegistrationPreparation", "applyDirectCommand", "switch c.Kind", "return nil; switch c.Kind", false},
		{"prepared command skips the mutation", executor, "resourceRegistrationPreparation", "applyDirectCommand", "applied, unchanged, err := NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row)", "if false { _, _, _ = NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row) }; applied, unchanged, err := false, false, error(nil)", false},
		{"prepared command defers the mutation", executor, "resourceRegistrationPreparation", "applyDirectCommand", "applied, unchanged, err := NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row)", "defer NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row); applied, unchanged, err := false, false, error(nil)", false},
		{"prepared command launches a goroutine", executor, "resourceRegistrationPreparation", "applyDirectCommand", "applied, unchanged, err := NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row)", "go NewResourceMirrorEmitter().UpsertTx(ctx, tx, p.row); applied, unchanged, err := false, false, error(nil)", false},
		{"prepared command bypasses verdict after mutation", executor, "resourceRegistrationPreparation", "applyDirectCommand", "if applied != *c.Applied || unchanged != *c.ProjectionUnchanged", "return nil; if applied != *c.Applied || unchanged != *c.ProjectionUnchanged", false},
		{"adapter diverts object ID", mirror, "ResourceMirrorEmitter", "UpsertTx", "ObjectID:        row.ObjectID,", "ObjectID:        otherID,", false},
		{"canonical command diverts transaction", sql, "", "UpsertTx", "tx.QueryRow(ctx, StmtRegistrationCommand,", "otherTx.QueryRow(ctx, StmtRegistrationCommand,", false},
		{"canonical command exits before mutation", sql, "", "UpsertTx", "var outcome Outcome", "return Outcome{}, nil; var outcome Outcome", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			copy[tc.file] = []byte(mutateRouteFunction(t, tc.file, string(copy[tc.file]), tc.receiver, tc.method, func(declaration string) string {
				require.Equal(t, 1, strings.Count(declaration, tc.old), "одна целевая позиция production source")
				return strings.Replace(declaration, tc.old, tc.replacement, 1)
			}))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, n)
				require.True(t, got["fixture/fixture"])
			} else {
				require.Zero(t, n)
				require.Empty(t, got)
			}
		})
	}
}

// R3 проверяет не имя err, а свежий результат прямого вызова и его guard.
// Все новые snippets используют допустимые Go bindings и типы.
func TestCensusDirectProducerErrorBinding(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	actual, count, err := census.Direct(corpus)
	require.NoError(t, err)
	require.Positive(t, count)
	require.True(t, actual[directParticipantPackage])
	fixture := directRouteFixture(corpus)
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, old, replacement string
		admitted               bool
	}{
		{"F3R2 testing parameter before factory", "w := newWorld(t)", `if t != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 testing parameter before constructor", "w := &world{}", `if t != nil {t.Fatal("stop")}; w := &world{}`, false},
		{"F3R2 parameter renamed err", "func TestWorld(t *testing.T) { w := newWorld(t); _ = w }", `func TestWorld(err *testing.T) {if err != nil {err.Fatal("stop")}; w := newWorld(err); _ = w}`, false},
		{"F3R2 alias parameter", "w := newWorld(t)", `other := t; if other != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 reference literal", "w := newWorld(t)", `other := &testing.T{}; if other != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 nil nonerror", "w := newWorld(t)", `var other *testing.T; if other != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 local reference result", "w := newWorld(t)", `_, result := referencePair(t); if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 wrong result position", "w := newWorld(t)", `result, _ := referenceFirst(t); if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 dead result declaration", "w := newWorld(t)", `var result error; if false {_, result = setupPair()}; if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 error result reassigned", "w := newWorld(t)", `_, result := setupPair(); result = setup(); if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 result alias", "w := newWorld(t)", `_, original := setupPair(); result := original; if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 result shadow", "w := newWorld(t)", `_, result := setupPair(); {result := t; if result != nil {t.Fatal("stop")}}; _ = result; w := newWorld(t)`, false},
		{"F3R2 nonadjacent result", "w := newWorld(t)", `_, result := setupPair(); _ = 0; if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 shadow function value", "w := newWorld(t)", `setupPair := referencePair; _, result := setupPair(t); if result != nil {t.Fatal("stop")}; w := newWorld(t)`, false},
		{"F3R2 error guard else stops", "w := newWorld(t)", `_, result := setupPair(); if result != nil {t.Fatal("stop")} else {t.SkipNow()}; w := newWorld(t)`, false},
		{"F3R2 shadow builtin error type", "func setupPair() (int,error)", "type error = *testing.T; func setupPair() (int,error)", false},
		{"F3R2 shadow nil binding", "w := newWorld(t)", `nil := error(nil); _, result := setupPair(); if result != nil {t.Fatal(result)}; w := newWorld(t)`, false},
		{"F3R2 direct local error pair", "w := newWorld(t)", `_, result := setupPair(); if result != nil {t.Fatal(result)}; w := newWorld(t)`, true},
		{"F3R2 local error single", "w := newWorld(t)", `result := setup(); if result != nil {t.Fatal(result)}; w := newWorld(t)`, true},
		{"F3R2 local error if init", "w := newWorld(t)", `if _, result := setupPair(); result != nil {t.Fatal(result)}; w := newWorld(t)`, true},
		{"F3R2 local error assigned if init", "w := newWorld(t)", `var result error; if _, result = setupPair(); result != nil {t.Fatal(result)}; w := newWorld(t)`, true},
		{"F3R2 fresh setup before constructor", "w := &world{}", `_, result := setupPair(); if result != nil {t.Fatalf("setup: %v", result)}; w := &world{}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			if tc.name == "F3R2 shadow builtin error type" {
				copy["fixture/world_test.go"] = []byte(strings.Replace(string(copy["fixture/world_test.go"]), "w := newWorld(t)", "_, result := setupPair(); if result != nil {t.Fatal(result)}; w := newWorld(t)", 1))
				requireDirectFixture(t, copy)
			}
			source := string(copy["fixture/world_test.go"])
			require.Equal(t, 1, strings.Count(source, tc.old))
			copy["fixture/world_test.go"] = []byte(strings.Replace(source, tc.old, tc.replacement, 1))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, n)
				require.True(t, got["fixture/fixture"])
			} else {
				require.Zero(t, n)
				require.Empty(t, got)
			}
		})
	}
}

// R3: comparison/continuation proof при единственном поддержанном write=true.
func TestCensusDirectProducerBooleanContinuation(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	actual, count, err := census.Direct(corpus)
	require.NoError(t, err)
	require.Positive(t, count)
	require.True(t, actual[directParticipantPackage])
	const file = "internal/apps/kaname/api/internal_iam/register_resource.go"
	fixture := directRouteFixture(corpus)
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, prefix string
		admitted     bool
	}{
		{"F4R2 true comparison return", "if write == true {return};", false},
		{"F4R2 fixed value self comparison", "if write == write {return};", false},
		{"F4R2 unknown value self comparison", "if ctx == ctx {return};", false},
		{"F4R2 constant comparison", "if 1 == 1 {return};", false},
		{"F4R2 alias bool conversion", "aliasWrite := write; if bool(aliasWrite) {return};", false},
		{"F4R2 self inequality false twin", "if write != write {return};", true},
		{"F4R2 reversed comparison return", "if true == write {return};", false},
		{"F4R2 inequality return", "if write != false {return};", false},
		{"F4R2 negated comparison return", "if !(write != true) {return};", false},
		{"F4R2 conjunction return", "if write && true {return};", false},
		{"F4R2 disjunction return", "if write || false {return};", false},
		{"F4R2 nested comparison return", "if (write == true) == true {return};", false},
		{"F4R2 both comparison branches return", "if write == true {return} else {return};", false},
		{"F4R2 both unknown branches return", "if ctx.Err() != nil {return} else {return};", false},
		{"F4R2 both nested unknown branches return", "if ctx.Err() != nil {if write {return}} else {return};", false},
		{"F4R2 unknown fixed-write expression", "if write == (len([]int{}) == 0) {return};", false},
		{"F4R2 opaque closure condition", "if func(value bool) bool {return value}(write) {return};", false},
		{"F4R2 bool alias return", "aliasWrite := write; if aliasWrite {return};", false},
		{"F4R2 bool alias comparison return", "aliasWrite := write; if aliasWrite != false {return};", false},
		{"F4R2 unsupported loop branch", "if ctx.Err() != nil {for {}};", false},
		{"F4R2 false comparison twin", "if write == false {return};", true},
		{"F4R2 false inequality twin", "if write != true {return};", true},
		{"F4R2 false conjunction twin", "if !write && true {return};", true},
		{"F4R2 false literal conjunction twin", "if write && false {return};", true},
		{"F4R2 error return twin", "if setupErr := ctx.Err(); setupErr != nil {return};", true},
		{"F4R2 else continuation twin", "if ctx.Err() != nil {return} else {_ = 0};", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			copy[file] = []byte(mutateRouteFunction(t, file, string(copy[file]), "RegisterResourceUseCase", "emit", func(declaration string) string {
				const target = "action := kanamerepo.ResourceDecisionUnregister"
				require.Equal(t, 1, strings.Count(declaration, target))
				return strings.Replace(declaration, target, strings.ReplaceAll(tc.prefix, "{return}", "{return \"\", false, false, nil}")+target, 1)
			}))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, n)
				require.True(t, got["fixture/fixture"])
			} else {
				require.Zero(t, n)
				require.Empty(t, got)
			}
		})
	}
}

// Безопасность вычисления условия проверяется раньше bool folding. Closure
// здесь намеренно не поддержана даже на short-circuited стороне выражения.
func TestCensusDirectProducerConditionEvaluation(t *testing.T) {
	var census check.ProducerSourceCache
	corpus := directRouteCorpus(t)
	actual, count, err := census.Direct(corpus)
	require.NoError(t, err)
	require.Positive(t, count)
	require.True(t, actual[directParticipantPackage])
	const file = "internal/apps/kaname/api/internal_iam/register_resource.go"
	fixture := directRouteFixture(corpus)
	requireDirectFixture(t, fixture)
	for _, tc := range []struct {
		name, condition string
		admitted        bool
	}{
		{"F4R3 executed left panic and false", `func() bool {panic("stop")}() && false`, false},
		{"F4R3 executed left panic or true", `func() bool {panic("stop")}() || true`, false},
		{"F4R3 executed right panic after true", `true && func() bool {panic("stop")}()`, false},
		{"F4R3 executed right panic after false", `false || func() bool {panic("stop")}()`, false},
		{"F4R3 executed left panic and write", `func() bool {panic("stop")}() && write`, false},
		{"F4R3 executed right panic after write", `write && func() bool {panic("stop")}()`, false},
		{"F4R3 unknown left and right panic", `ctx.Err() != nil && func() bool {panic("stop")}()`, false},
		{"F4R3 unknown left or right panic", `ctx.Err() != nil || func() bool {panic("stop")}()`, false},
		{"F4R3 nested absorbing condition", `(func() bool {panic("stop")}() && false) == false`, false},
		{"F4R3 negated absorbing condition", `!(func() bool {panic("stop")}() || true)`, false},
		{"F4R3 conservative unreachable right and", `false && func() bool {panic("stop")}()`, false},
		{"F4R3 conservative unreachable right or", `true || func() bool {panic("stop")}()`, false},
		{"F4R3 conservative unreachable right write", `write || func() bool {panic("stop")}()`, false},
		{"F4R3 conservative nonterminal left closure", `func() bool {return true}() && false`, false},
		{"F4R3 conservative nonterminal right closure", `true && func() bool {return true}()`, false},
		{"F4R3 conservative unused closure argument", `fmt.Sprint(func(){panic("stop")}) != "" && false`, false},
		{"F4R3 conservative terminal method in closure", `func() bool {var stop interface{SkipNow()}; stop.SkipNow(); return false}() && false`, false},
		{"F4R3 terminal selector before absorbing false", `interface{Fatal() bool}(nil).Fatal() && false`, false},
		{"F4R3 terminal selector before absorbing true", `interface{SkipNow() bool}(nil).SkipNow() || true`, false},
		{"F4R3 conservative unreachable terminal selector", `false && interface{Fatal() bool}(nil).Fatal()`, false},
		{"F4R3 pure literal and twin", "true && false", true},
		{"F4R3 pure literal or twin", "false || true", true},
		{"F4R3 pure write and twin", "write && false", true},
		{"F4R3 pure write or twin", "write || true", true},
		{"F4R3 pure comparison twin", "(write == true) && !false", true},
		{"F4R3 supported dynamic left and twin", "ctx.Err() != nil && false", true},
		{"F4R3 supported dynamic left or twin", "ctx.Err() != nil || true", true},
		{"F4R3 supported dynamic right and twin", "false && (ctx.Err() != nil)", true},
		{"F4R3 supported dynamic right or twin", "true || (ctx.Err() != nil)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fixture)
			copy[file] = []byte(mutateRouteFunction(t, file, string(copy[file]), "RegisterResourceUseCase", "emit", func(declaration string) string {
				const target = "action := kanamerepo.ResourceDecisionUnregister"
				require.Equal(t, 1, strings.Count(declaration, target))
				// Тело не останавливает путь: отрицание относится именно к Cond.
				return strings.Replace(declaration, target, "if "+tc.condition+" {_ = 0};"+target, 1)
			}))
			got, n, err := census.Direct(copy)
			require.NoError(t, err)
			if tc.admitted {
				require.Equal(t, 1, n)
				require.True(t, got["fixture/fixture"])
			} else {
				require.Zero(t, n)
				require.Empty(t, got)
			}
		})
	}
}
