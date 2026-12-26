// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// sign_in_lane_reconciler_injection_test.go — доказательство способности гейта
// упасть И смолчать.
//
// Инъекция подаёт НАСТОЯЩИЙ вход — сборщик хуков в том виде, в каком он лежал на
// `kaname@5303cebd`: со своим построением реконсайлера и без параметра
// (kaname#116). Судимые узлы (построение `reconcileapp.New`, параметр
// `*reconcileapp.Reconciler`) дословны; вариант использования, которому сборщик
// передавал экземпляр, заменён живым — прежний (глагол заведения личности по
// внешнему удостоверению) снят kaname#929, а гейт его не судит. Законные близнецы — те же формы записи там, где они законны.
// Разбор принимает имя сборщика параметром, поэтому дефект подаётся дословно, с
// прежним именем, хотя живой гейт стережёт уже сборщик полосы своего входа.
package main

import (
	"strings"
	"testing"
)

// hookLaneDefectSrc — дефект дословно: свой экземпляр, параметра нет.
const hookLaneDefectSrc = `package main

import (
	reconcileapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

func buildHooksMux(pool *pgxpool.Pool, catalogSource catalog.Source, logger *slog.Logger) http.Handler {
	provisionReconciler := reconcileapp.New(kanamepg.NewReconcileAdapter(pool, catalogSource), logger, catalogSource)
	userInvite := userapp.NewInviteUserUseCase(kanameRepo, opsRepo, relationStore).
		WithObjectReconciler(provisionReconciler)
	return mux(userInvite)
}
`

// hookLaneFixedSrc — он же после правки: экземпляр принимается параметром.
const hookLaneFixedSrc = `package main

import (
	reconcileapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

func buildHooksMux(pool *pgxpool.Pool, bindingReconciler *reconcileapp.Reconciler, logger *slog.Logger) http.Handler {
	userInvite := userapp.NewInviteUserUseCase(kanameRepo, opsRepo, relationStore).
		WithObjectReconciler(bindingReconciler)
	return mux(userInvite)
}
`

// hookLaneRenamedAliasSrc — законный близнец: ТОТ ЖЕ дефект под ДРУГИМ
// псевдонимом импорта. Распознаватель читает псевдоним из объявления импорта,
// поэтому переименование его не обманывает — форма, о которой он не знал бы,
// давала бы МОЛЧАНИЕ, а не находку.
const hookLaneRenamedAliasSrc = `package main

import (
	rec "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

func buildHooksMux(pool *pgxpool.Pool, logger *slog.Logger) http.Handler {
	own := rec.New(adapter, logger, catalogSource)
	return mux(own)
}
`

// hookLaneProseSrc — законный близнец: имя построения названо в КОММЕНТАРИИ и в
// СТРОКЕ, а вызова нет. Гейт судит узел разбора и обязан молчать — иначе он
// краснел бы на собственном объяснении.
const hookLaneProseSrc = `package main

import (
	reconcileapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

// Реконсайлер здесь НЕ строится: reconcileapp.New зовут в wiring.go, а сюда
// экземпляр приезжает параметром.
const why = "reconcileapp.New — второе построение было бы вторым решением"

func buildHooksMux(bindingReconciler *reconcileapp.Reconciler) http.Handler {
	return mux(bindingReconciler, why)
}
`

// TestHookLaneGateRedsOnItsOwnBuild — инъекция настоящим дефектом.
func TestHookLaneGateRedsOnItsOwnBuild(t *testing.T) {
	r, err := readHookLane("hooks_mux.go", []byte(hookLaneDefectSrc), "buildHooksMux")
	if err != nil {
		t.Fatalf("разбор инъекции: %v", err)
	}
	if r.Calls == 0 {
		t.Fatalf("перепись инъекции пуста — разбор ничего не прочитал, и его молчание "+
			"сказано ни о чём: %+v", r)
	}
	if len(r.Builds) != 1 {
		t.Fatalf("собственное построение НЕ опознано: построений %d при переписи %+v\n"+
			"Гейт, не краснеющий на дефекте, из которого он выведен, не удерживает ничего",
			len(r.Builds), r)
	}
	if r.AcceptsReconciler {
		t.Errorf("сборщик дефекта параметра не несёт, а разбор насчитал, что несёт: %+v", r)
	}
}

// TestHookLaneGateRedsUnderARenamedAlias — та же находка под другим псевдонимом.
func TestHookLaneGateRedsUnderARenamedAlias(t *testing.T) {
	r, err := readHookLane("hooks_mux.go", []byte(hookLaneRenamedAliasSrc), "buildHooksMux")
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}
	if r.Alias != "rec" {
		t.Fatalf("псевдоним прочитан как %q вместо \"rec\" — распознаватель читает имя "+
			"пакета, а не объявление импорта, и переименование увело бы построение вне "+
			"наблюдения", r.Alias)
	}
	if len(r.Builds) != 1 {
		t.Fatalf("построение под псевдонимом %q не опознано: %+v", r.Alias, r)
	}
}

// TestHookLaneGateStaysSilentOnLegalTwins — гейт обязан молчать там, где форма
// законна.
func TestHookLaneGateStaysSilentOnLegalTwins(t *testing.T) {
	t.Run("экземпляр принимается параметром", func(t *testing.T) {
		r, err := readHookLane("hooks_mux.go", []byte(hookLaneFixedSrc), "buildHooksMux")
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if len(r.Builds) != 0 {
			t.Fatalf("исправленный сборщик объявлен строящим: %+v", r)
		}
		if !r.AcceptsReconciler {
			t.Fatalf("параметр *Reconciler не опознан — тогда гейт не отличил бы «принимает» "+
				"от «не материализует вовсе»: %+v", r)
		}
	})

	t.Run("имя построения названо в комментарии и строке", func(t *testing.T) {
		r, err := readHookLane("hooks_mux.go", []byte(hookLaneProseSrc), "buildHooksMux")
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if len(r.Builds) != 0 {
			t.Fatalf("гейт судит подстроку, а не узел разбора: построений %d на файле БЕЗ "+
				"вызова — он краснел бы на собственном объяснении: %+v", len(r.Builds), r)
		}
		if !r.AcceptsReconciler {
			t.Fatalf("параметр не опознан на законном близнеце: %+v", r)
		}
	})

	t.Run("чужой пакет с тем же именем New", func(t *testing.T) {
		const src = `package main

import (
	other "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	reconcileapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

func buildHooksMux(bindingReconciler *reconcileapp.Reconciler) http.Handler {
	u := other.New(repo)
	return mux(u, bindingReconciler)
}
`
		r, err := readHookLane("hooks_mux.go", []byte(src), "buildHooksMux")
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if len(r.Builds) != 0 {
			t.Fatalf("построение ЧУЖОГО пакета объявлено находкой — распознаватель судит "+
				"имя метода, а не пакет: %+v", r)
		}
	})
}

// TestHookLaneGateNoticesAMissingParameter — вторая сторона: своего не строит И
// параметра не несёт. Без этой ветви «полоса материализацию не ведёт вовсе»
// читалось бы как исправное состояние.
func TestHookLaneGateNoticesAMissingParameter(t *testing.T) {
	const src = `package main

import (
	reconcileapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
)

var _ = reconcileapp.Reconciler{}

func buildHooksMux(pool *pgxpool.Pool) http.Handler { return mux(pool) }
`
	r, err := readHookLane("hooks_mux.go", []byte(src), "buildHooksMux")
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}
	if len(r.Builds) != 0 || r.AcceptsReconciler {
		t.Fatalf("ожидалось «не строит и не принимает», прочитано %+v", r)
	}
	if r.Params == 0 {
		t.Fatalf("параметры сборщика не прочитаны — перепись обязана их называть, иначе "+
			"«параметра нет» неотличимо от «сборщика не нашли»: %+v", r)
	}
	if !strings.Contains(r.Alias, "reconcileapp") {
		t.Fatalf("псевдоним не прочитан: %+v", r)
	}
}

// kaname#1282 strengthens the gate while the earlier probes still exercise both
// sides of the #116 contract.
func TestAsyncHookLaneGateRejectsReintroducedReconciliation(t *testing.T) {
	const clean = `package main
func buildHooksMux(writer activationWriter) http.Handler {
	// reconcile.New belongs to the consumer.
	return mux(writer)
}
`
	const importOnly = `package main
import _ "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
func buildHooksMux(writer activationWriter) http.Handler { return mux(writer) }
`
	for _, tc := range []struct {
		name, src, builder, want string
	}{
		{"собственный экземпляр", hookLaneDefectSrc, "buildHooksMux", "строит"},
		{"переименованный импорт", hookLaneRenamedAliasSrc, "buildHooksMux", "строит"},
		{"общий экземпляр передан в запрос", hookLaneFixedSrc, "buildHooksMux", "принимает"},
		{"один импорт", importOnly, "buildHooksMux", "импортирует"},
		{"потерянный сборщик", clean, "notFound", "не прочитан"},
		{"работа у писателя", clean, "buildHooksMux", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := readHookLane("hooks_mux.go", []byte(tc.src), tc.builder)
			if err != nil {
				t.Fatal(err)
			}
			if problem := asyncHookLaneViolation(r); (tc.want == "" && problem != "") ||
				(tc.want != "" && !strings.Contains(problem, tc.want)) {
				t.Fatalf("ожидалось %q, получено %q (%+v)", tc.want, problem, r)
			}
		})
	}
}

func TestQueuedBindingSizeWiringRejectsAMuteWorker(t *testing.T) {
	const base = `package main
func serve(svcs services) {
	engine := reconcile.New(adapter, logger, catalog)
	seed.NewReconcileWorker(engine, adapter, seed.ReconcileWorkerConfig{Work: queue})
}
`
	const constructor = "reconcile.New(adapter, logger, catalog)"
	for _, tc := range []struct {
		name, src         string
		workers, observed int
	}{
		{"общий наблюдатель", strings.Replace(base, constructor, constructor+".WithSizeRecorder(svcs.bindingSizeRecorder)", 1), 1, 1},
		{"наблюдателя нет", base, 1, 0},
		{"свой наблюдатель", strings.Replace(base, constructor, constructor+".WithSizeRecorder(reg.NewBindingMaterializationRecorder())", 1), 1, 0},
		{"наблюдатель у другого экземпляра", strings.Replace(base, constructor, constructor+"\n unused := "+constructor+".WithSizeRecorder(svcs.bindingSizeRecorder)", 1), 1, 0},
		{"очередь потеряна", strings.Replace(base, "Work: queue", "Work: nil", 1), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workers, observed, err := queuedBindingSizeWiring("serve.go", []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			if workers != tc.workers || observed != tc.observed {
				t.Fatalf("рабочих очередей %d, с наблюдателем %d; ожидалось %d и %d",
					workers, observed, tc.workers, tc.observed)
			}
		})
	}
}
