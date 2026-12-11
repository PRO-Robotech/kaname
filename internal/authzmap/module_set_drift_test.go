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
// # Базовый каталог и отдельная публикация
//
// Базовый каталог выводится из встроенных манифестов. Модули, поставляемые
// через отдельную публикацию, добавляют свои типы в живой каталог.
// Словарь platformmodules объявляет домены типов обеих групп. Проверка сверяет
// его с точным объединением групп и следит, чтобы они не пересекались.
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

// TestModuleSet_MatchesTheSpellingDeclaration сверяет модули с доменами типов.
func TestModuleSet_MatchesTheSpellingDeclaration(t *testing.T) {
	// Канонический манифест Iori поставляется отдельной публикацией из
	// PRO-Robotech/iori, deploy/kaname/iori.iam.yaml.
	const publishedModule = "iori"
	seedModules := authzmap.CatalogSeedModules()
	expected := append([]string{publishedModule}, seedModules...)
	slices.Sort(expected)

	var declaredModules []string
	for _, m := range platformmodules.All() {
		if m.ObjectDomain != "" {
			declaredModules = append(declaredModules, m.CatalogModule)
		}
	}
	slices.Sort(declaredModules)

	t.Logf("перепись: базовый каталог %d (%s), отдельная публикация %s, модули с доменом типов %d (%s)",
		len(seedModules), strings.Join(seedModules, ", "), publishedModule,
		len(declaredModules), strings.Join(declaredModules, ", "))

	if len(seedModules) == 0 || len(declaredModules) == 0 {
		t.Fatalf("пустой вход сверки: модулей базового каталога %d, модулей с доменом типов %d",
			len(seedModules), len(declaredModules))
	}
	if slices.Contains(seedModules, publishedModule) {
		t.Fatalf("отдельно публикуемый модуль %q попал в базовый каталог", publishedModule)
	}
	if !slices.Equal(declaredModules, expected) {
		t.Errorf("модули с доменом типов = %v, базовый каталог и отдельная публикация дают %v",
			declaredModules, expected)
	}
}
