// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmap_test

// module_set_drift_test.go — набор модулей платформы: ПИН состава и сверка с
// объявлением написаний.
//
// # Что здесь было и почему половина утверждений СНЯТА ВМЕСТЕ С ПРЕДМЕТОМ
//
// Прежняя редакция сверяла ДВА объявления набора: приставки ключей
// `objectTypes` и литерал домена `knownModules`. Литерал снят задачей kacho#1927 —
// набор выводится из тех же ключей одним производителем
// (`CatalogSeedModules`), — и обе стороны сверки стали одной. Оставить её как
// есть было нельзя: `domain.IsKnownModule` перестал существовать, и утверждения
// (1) и (2) не «ослабли», а лишились ВХОДА, продолжая выглядеть работающими
// (`testing.md` §«Гейт на класс», п. 9).
//
// # Что осталось и почему это не пустая проба
//
// Встроенный посев выводится из приставок типов объектов. Независимый реестр
// `corelib/platformmodules` объявляет домены типов платформы. Сверка требует,
// чтобы непустые домены соответствовали модулям встроенного посева и
// зарезервированному домену Iori. Его написание объявлено в corelib#129,
// а допуск Iori в каталог ведётся отдельно в kaname#1167.
//
// Плюс ПИН точного состава: он даёт читаемый отказ, когда набор изменился, и
// заставляет назвать изменение решением, а не побочным эффектом правки таблицы
// типов.

import (
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/platformmodules"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
)

// TestModuleSet_PinnedComposition — ПИН точного состава набора.
//
// Набор закрыт, растёт решением и попадает в клиентские поверхности (перечни
// модулей в документации и в комментариях контракта, гейт
// `internal/repohygiene` `TestClientTruthIAMModuleSet`). Изменение состава
// обязано ронять эту пробу, а не проезжать вместе с новой строкой `objectTypes`.
func TestModuleSet_PinnedComposition(t *testing.T) {
	got := authzmap.CatalogSeedModules()
	want := []string{"compute", "iam", "loadbalancer", "registry", "storage", "vpc"}

	t.Logf("перепись: модулей выведено %d (%s); грантуемых пар %d",
		len(got), strings.Join(got, ", "), len(authzmap.Catalog()))

	if len(got) == 0 {
		t.Fatal("набор пуст — обход беспредметен: «сошлось» здесь неотличимо от «не прочитано»")
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("набор модулей = %v, ожидался %v — состав изменился; "+
			"это решение, и оно обязано быть названо, а не проехать с новой строкой objectTypes",
			got, want)
	}
}

// TestModuleSet_MatchesTheSpellingDeclaration — сверка с `corelib/platformmodules`.
//
// Точное равенство выявляет пропущенные домены и объявления без грантуемых
// пар. Для Iori одновременно требуется объявление домена и отсутствие модуля
// во встроенном посеве.
func TestModuleSet_MatchesTheSpellingDeclaration(t *testing.T) {
	const reservedModule = "iori"

	catalogSide := authzmap.CatalogSeedModules()
	if slices.Contains(catalogSide, reservedModule) {
		t.Fatalf("зарезервированный модуль %q попал во встроенный посев: %v", reservedModule, catalogSide)
	}
	wantSpelling := append([]string{reservedModule}, catalogSide...)
	slices.Sort(wantSpelling)

	modules := platformmodules.All()
	var spellingSide []string
	for _, m := range modules {
		if m.ObjectDomain == "" {
			// Пустой домен — не «неизвестно», а «модель не объявляет ни одного
			// типа этого модуля» (так у geo). Такой модуль грантуемых пар не
			// имеет by construction и в наборе стоять не должен.
			continue
		}
		spellingSide = append(spellingSide, m.CatalogModule)
	}
	slices.Sort(spellingSide)

	t.Logf("перепись: сторона каталога %d (%s); сторона написаний %d (%s), "+
		"всего объявлено служб %d",
		len(catalogSide), strings.Join(catalogSide, ", "),
		len(spellingSide), strings.Join(spellingSide, ", "),
		len(modules))

	if len(catalogSide) == 0 || len(spellingSide) == 0 {
		t.Fatalf("одна из сторон пуста (%d и %d) — сверять нечего",
			len(catalogSide), len(spellingSide))
	}
	if !slices.Equal(spellingSide, wantSpelling) {
		t.Errorf("модули с непустым доменом = %v, ожидались %v (встроенный посев и зарезервированный %q)",
			spellingSide, wantSpelling, reservedModule)
	}
}
