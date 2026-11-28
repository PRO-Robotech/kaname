// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// catalog_roundtrip_test.go — предпосылка, на которой стоят читатели каталога
// сборки (kacho#1980).
//
// `Catalog()` производит пары, разбивая ключи закрытой таблицы по ПЕРВОЙ точке;
// `ObjectType(module, resource)` ищет по склейке `module + "." + resource`.
// Пока разбиение и склейка обратны друг другу, промах у пары, ПРИШЕДШЕЙ ИЗ
// `Catalog()`, невозможен by construction — и именно на этом стоят ветви
// вызывающих, которые промах называют, но исполниться не могут.
//
// Предпосылка проверяется, а не предполагается: смени кто-нибудь разбиение (на
// последнюю точку, на строгую пару сегментов), обратность отпадёт молча, а
// вызывающие начнут получать тип `""` — значение, которое дальше сравнивается,
// печатается и попадает в проекции наравне с настоящим.
package authzmap_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
)

// TestCatalogPairsAlwaysResolveBackToTheirType — каждая пара, которую отдал
// `Catalog()`, резолвится обратно в тип.
func TestCatalogPairsAlwaysResolveBackToTheirType(t *testing.T) {
	entries := authzmap.Catalog()

	// Положительный контроль: на пустом перечне утверждение ниже истинно
	// вакуумно — «промахов ноль» означало бы «ничего не спрашивали».
	if len(entries) == 0 {
		t.Fatal("перечень сборки пуст: обход пустой, и «промахов ноль» неотличимо от " +
			"«ноль спрошенного»")
	}

	misses := 0
	for _, e := range entries {
		fgaType, ok := authzmap.ObjectType(e.Module, e.Resource)
		if !ok {
			misses++
			t.Errorf("пара %q.%q пришла из Catalog(), но ObjectType её не знает: разбиение "+
				"ключа и склейка перестали быть обратными, и вызывающие получают тип \"\"",
				e.Module, e.Resource)
			continue
		}
		if fgaType == "" {
			t.Errorf("пара %q.%q резолвится в ПУСТОЙ тип: пустое значение неотличимо от "+
				"промаха у всякого, кто читает только тип", e.Module, e.Resource)
		}
	}

	t.Logf("осмотрено: пар перечня сборки %d; промахов %d", len(entries), misses)
}

func TestCatalogSeedResourcesCarryOrdinaryTypesAndTheExactApplyCapability(t *testing.T) {
	ordinary := make(map[string]string)
	for _, entry := range authzmap.Catalog() {
		typ, ok := authzmap.ObjectType(entry.Module, entry.Resource)
		require.True(t, ok, "%s.%s", entry.Module, entry.Resource)
		ordinary[entry.Module+"."+entry.Resource] = typ
	}
	require.NotEmpty(t, ordinary)

	apply, ok := domain.GrantCapabilityApplyAccessLabel.RuleRef()
	require.True(t, ok)
	_, ordinaryApply := authzmap.ObjectType(apply.Module, apply.Resource)
	require.False(t, ordinaryApply)

	want := len(ordinary)
	seeded := authzmap.CatalogSeedResources()
	require.Len(t, seeded, want+1)
	applyRows := 0
	for _, r := range seeded {
		require.Equal(t, r.Module+"."+r.Resource, r.Dotted)
		if r.Dotted == apply.Dotted() {
			require.Equal(t, grantcapability.AccessLabelObjectType, r.ObjectType)
			applyRows++
			continue
		}
		typ, present := ordinary[r.Dotted]
		require.True(t, present, "лишняя или повторная строка посева %q", r.Dotted)
		require.Equal(t, typ, r.ObjectType, "строка посева %q", r.Dotted)
		delete(ordinary, r.Dotted)
	}
	require.Empty(t, ordinary, "обычные пары, потерянные при посеве")
	require.Equal(t, 1, applyRows)

	var applyVerbs []authzmap.CatalogSeedVerb
	for _, v := range authzmap.CatalogSeedVerbs() {
		if v.Module == apply.Module && v.Resource == apply.Resource {
			applyVerbs = append(applyVerbs, v)
		}
	}
	require.Equal(t, []authzmap.CatalogSeedVerb{{Module: apply.Module, Resource: apply.Resource, Verb: apply.Verb}}, applyVerbs)
}

// TestCatalogKeysSplitOnTheFirstDot — обратность разбиения и склейки, спрошенная
// у самой функции разбиения, а не выведенная из результата выше.
//
// Без неё предыдущая проба зеленела бы и на разбиении, которое обратно СЛУЧАЙНО
// — например, пока ни один ключ не несёт второй точки.
func TestCatalogKeysSplitOnTheFirstDot(t *testing.T) {
	checked, multiDot := 0, 0
	for _, k := range authzmap.CatalogKeys() {
		module, resource, ok := authzmap.SplitObjectType(k)
		if !ok {
			t.Errorf("ключ %q не разбирается вовсе", k)
			continue
		}
		checked++
		if strings.Count(k, ".") > 1 {
			multiDot++
		}
		if got := module + "." + resource; got != k {
			t.Errorf("склейка сегментов ключа %q даёт %q — разбиение и склейка не обратны", k, got)
		}
	}
	if checked == 0 {
		t.Fatal("ключей не осмотрено ни одного")
	}
	t.Logf("осмотрено: ключей %d, из них с несколькими точками %d", checked, multiDot)
}

// TestRoundtripPredicateIsCapableOfSayingNo — предъявление предиката.
//
// Обе пробы выше на живом дереве зелены, и это делает их неотличимыми от проб,
// чей предикат отвечает «да» всему. Здесь предикату подаются входы, на которых
// он ОБЯЗАН сказать «нет»: иначе его молчание выше ничего не стоит.
func TestRoundtripPredicateIsCapableOfSayingNo(t *testing.T) {
	// Половина 1: `ObjectType` обязана знать «не знаю».
	if _, ok := authzmap.ObjectType("nosuchmodule", "nosuchresource"); ok {
		t.Error("ObjectType обязана отвечать ok=false на паре вне закрытой таблицы — " +
			"иначе проба обратности зеленела бы на любом разбиении")
	}
	// Законный близнец: настоящая пара по-прежнему резолвится.
	if _, ok := authzmap.ObjectType("vpc", "network"); !ok {
		t.Error("положительный близнец: настоящая пара обязана резолвиться")
	}

	// Половина 2: `SplitObjectType` обязана отвергать ключ без точки и ключ,
	// у которого сегмент пуст, — то есть ровно те формы, на которых склейка
	// перестала бы быть обратной.
	for _, bad := range []string{"nodot", ".leading", "trailing.", ""} {
		if _, _, ok := authzmap.SplitObjectType(bad); ok {
			t.Errorf("SplitObjectType обязана отвергать %q", bad)
		}
	}
	// Законный близнец: ключ с несколькими точками разбирается по ПЕРВОЙ и
	// склеивается обратно. Он же показывает, что обратность не держится на том,
	// что вторых точек сегодня нет.
	module, resource, ok := authzmap.SplitObjectType("mod.res.sub")
	if !ok || module != "mod" || resource != "res.sub" || module+"."+resource != "mod.res.sub" {
		t.Errorf("ключ с несколькими точками обязан разбираться по первой и склеиваться "+
			"обратно, получено (%q, %q, %v)", module, resource, ok)
	}
}
