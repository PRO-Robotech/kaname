// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalog

import (
	"fmt"
	"sort"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
)

// Facts — НЕИЗМЕНЯЕМЫЙ каталожный факт на один момент времени.
//
// Значение собирается один раз и после этого не правится: обновление снимка
// строит НОВОЕ значение и подменяет указатель. Поэтому вызывающий, взявший факт,
// держит согласованное множество до конца своего вычисления — половины
// обновления он не увидит ни при какой конкуренции.
type Facts struct {
	// verbsByFGAType — набор глаголов ЖИВОГО типа, в имени словаря МОДЕЛИ
	// (`vpc_network`), отсортированный. Ключ переведён здесь, один раз, а не у
	// каждого вызывающего: соединение колонок разных словарей не совпадает
	// никогда и молча.
	verbsByFGAType map[string][]string
	verbsByDotted  map[string][]string
	common         []string
	all            []string
	// modules — ЖИВЫЕ строки `catalog_module`, индекс членства. Хранится
	// отдельным набором, а не выводится из `verbsByFGAType`: приставка имени
	// типа МОДЕЛИ модулю не равна (`nlb_listener` против модуля
	// `loadbalancer`), и вывод оттуда дал бы третий словарь имени модуля.
	modules map[string]struct{}
	// moduleOrder — тот же набор в порядке чтения, для переписей и текстов
	// отказа. Копия отдаётся наружу, чтобы вызывающий не испортил снимок
	// сортировкой на месте.
	moduleOrder []string
	// fgaTypeByDotted — переходник «точечное имя каталога → имя типа МОДЕЛИ»,
	// собранный ИЗ ЖИВЫХ СТРОК.
	//
	// Раньше это спрашивалось у `authzmap.FGAObjectType`, то есть у словаря,
	// ПОРОЖДЁННОГО СБОРКОЙ. Направление СНЯТИЯ такой переходник закрывал (строка
	// исчезла — читатель её не видит), а направление ЗАВЕДЕНИЯ не закрывал ничем:
	// тип, которого сборка не знала, получал «не найдено», и строка пропускалась
	// МОЛЧА — при живом членстве модуля и роли, созданной без отказа (kacho#1816,
	// IAM-CT-2-14).
	//
	// Вторым переходником это не является: соответствие здесь не вычисляется, а
	// читается из строки, куда его положил манифест модуля. Согласие с таблицей
	// сборки на посеянных строках держит страж старта.
	fgaTypeByDotted map[string]string
	// resources — ЖИВЫЕ пары каталога в порядке точечного ключа.
	//
	// Хранится перечнем, а не выводится из `fgaTypeByDotted` обходом карты:
	// обход карты в Go не упорядочен, а порядок здесь — часть контракта витрины
	// разрешений, которая эти пары показывает арендатору.
	//
	// Пара хранится РАЗОБРАННОЙ, хотя точечный ключ её и определяет: разбор по
	// первой точке — правило, знать которое есть работа сборщика факта, а не
	// каждого читателя. Второе место, знающее это правило, разошлось бы с первым
	// на ресурсе, чьё имя содержит точку.
	resources []ResourceEntry
	// retired — СНЯТЫЕ пары каталога в порядке точечного ключа, каждая со своим
	// преемником.
	//
	// Хранится В ТОМ ЖЕ значении, что и живые: арендатор видит обе половины
	// ОДНИМ ответом, и взять их из двух разных фактов значило бы собрать витрину
	// из двух снимков — ресурс оказался бы в обоих перечнях сразу либо ни в
	// одном (kacho#1814, IAM-SUC-09).
	retired []RetiredEntry
	// containers — точечный тип → его сведения о публичном чтении: объявлен ли
	// он контейнером и какие живые типы указывают на него (kaname#856).
	containers map[string]containerFact
	// containerVerbs — точечный тип → контейнерные действия ЖИВОГО типа по имени
	// (kaname#1003, Р2а). Читается из тех же строк `catalog_verb`, что набор
	// глаголов типа, и в него не входит: строка контейнерного действия ярусная.
	containerVerbs           map[string]map[string]ContainerGrant
	grantVerbs               map[string]map[string]bool
	childRegistrations       map[string]ChildRegistrationPolicy
	childRegistrationParents map[[2]string]string
	// materializableDotted — отсортированный набор для подстановок, вычисленный
	// один раз из этого снимка. Наружу его срез не передаётся без копии.
	materializableDotted         []string
	externalAccessLabelResources map[string]bool
}

// ContainerGrant — отношение на родителе, которое даёт поимённо названное
// контейнерное действие ресурса (kaname#1003, Р2а): «создать учётку в аккаунте»
// есть `account#service_account_creator`.
type ContainerGrant struct {
	// Verb — имя действия (`create`).
	Verb string
	// ParentType — тип родителя в словаре МОДЕЛИ (`account`).
	ParentType string
	// Relation — отношение на родителе (`service_account_creator`).
	Relation string
}

// containerFact — сведения одного типа о публичном чтении детям.
type containerFact struct {
	module   string
	declared bool
	// children — точечные типы живых строк, чей указатель называет этот тип,
	// отсортированно, вместе с модулем строки.
	children []ResourceEntry
}

// RetiredEntry — одна СНЯТАЯ пара каталога и её преемник.
//
// Глаголов запись НЕ несёт, и это решение, а не пропуск: строка `catalog_verb`
// снята вместе с ресурсом, спрашивать набор не у кого, а выдать глаголы
// ПРЕЕМНИКА под именем снятого значило бы утверждать совпадение наборов,
// которого никто не проверял.
type RetiredEntry struct {
	Module   string
	Resource string
	// SupersededBy — точечное имя ЖИВОГО ресурса взамен снятого; пусто означает
	// «преемник не назван», а не «преемник — пустая строка».
	SupersededBy string
}

// ResourceEntry — одна ЖИВАЯ пара каталога вместе с именем её типа в словаре
// МОДЕЛИ ПРАВ.
//
// Три величины отдаются ВМЕСТЕ намеренно. Имя типа не выводится из пары
// (правила `<модуль>_<ресурс>`, верного на всех строках, не существует — см.
// `ResourceRow.ObjectType`), поэтому читатель, получивший пару без имени, пошёл
// бы за ним к словарю, ПОРОЖДЁННОМУ СБОРКОЙ, — то есть ровно туда, откуда его
// уводит этот перечень.
type ResourceEntry struct {
	Module   string
	Resource string
	// ObjectType — имя типа в словаре МОДЕЛИ ПРАВ (`vpc_network`, `account`).
	ObjectType string
}

// NewFacts собирает факт из ОБЕИХ половин каталога.
//
// Половины приходят одним значением (`Halves`) и берутся из ОДНОГО снимка:
// собранный из двух моментов факт показал бы ресурс в обоих перечнях сразу либо
// ни в одном (kacho#1814).
//
// ПУСТАЯ СНЯТАЯ ПОЛОВИНА ЗАКОННА и означает «снятого нет» — в отличие от живой,
// пустота которой отвергается ниже. Величина эта платформенная: сегодня снятых
// строк три при двадцати семи живых, и «ноль» здесь честный ответ, а не признак
// непрочитанного. Отличать непрочитанное обязан ВЫЗЫВАЮЩИЙ, и единственный, кому
// это важно, — снимок: он берёт обе половины у порта, который иначе как парой их
// не отдаёт.
//
// ПУСТОЕ МНОЖЕСТВО ОТВЕРГАЕТСЯ, и это не перестраховка. Пустой снимок отверг бы
// ВСЕ правила арендатора разом, и снаружи это читалось бы как «продукт сломан»,
// а не как «миграции не применены». На старте до этого не доходит — страж
// отказывает в пуске раньше, — но обновление снимка идёт БЕЗ стража, и пустой
// ответ там обязан быть отказом обновления, а не новым снимком.
func NewFacts(h Halves) (*Facts, error) {
	rows := h.Live
	if len(rows.Modules) == 0 || len(rows.Resources) == 0 || len(rows.Verbs) == 0 {
		return nil, fmt.Errorf("каталог модуля пуст: строк модулей/ресурсов/глаголов %d/%d/%d — "+
			"пустой снимок отверг бы ВСЕ правила разом, и это читалось бы как поломка продукта, "+
			"а не как непринятые миграции (kacho#1816, IAM-CT-2-02)",
			len(rows.Modules), len(rows.Resources), len(rows.Verbs))
	}

	modules := make(map[string]struct{}, len(rows.Modules))
	moduleOrder := make([]string, 0, len(rows.Modules))
	for _, m := range rows.Modules {
		if _, dup := modules[m]; dup {
			continue
		}
		modules[m] = struct{}{}
		moduleOrder = append(moduleOrder, m)
	}
	sort.Strings(moduleOrder)

	live := make(map[string]bool, len(rows.Resources))
	fgaTypeByDotted := make(map[string]string, len(rows.Resources))
	resources := make([]ResourceEntry, 0, len(rows.Resources))
	apply, _ := domain.GrantCapabilityApplyAccessLabel.RuleRef()
	applyDotted := apply.Module + "." + apply.Resource
	for _, r := range rows.Resources {
		dotted := r.Module + "." + r.Resource
		if dotted == applyDotted || r.ObjectType == grantcapability.AccessLabelObjectType {
			if dotted != applyDotted || r.ObjectType != grantcapability.AccessLabelObjectType ||
				len(r.ParentTypes) != 0 || len(r.ParentNames) != 0 || r.PublicReadToChildren {
				return nil, fmt.Errorf("каталог %s содержит недопустимый тип для отдельного права на определение", dotted)
			}
		}
		live[dotted] = true
		// Строка БЕЗ имени типа — ОТКАЗ, а не пропуск. Пропуск здесь и есть тот
		// дефект, ради снятия которого колонка заведена: ресурс существует,
		// членство модуля отвечает «да», роль создаётся без отказа — и проекция
		// по нему пуста, о чём не говорит ни одна полоса.
		//
		// Схема такой строки не производит (`object_type NOT NULL` плюс
		// грамматика), поэтому предмет отказа — читатель, собравший строки в
		// ПАМЯТИ: деривация манифеста и фикстуры. Там ключа нет by construction,
		// и молчание отличалось бы от исправной работы только числом пар, которое
		// никто не смотрит.
		if r.ObjectType == "" {
			return nil, fmt.Errorf("строка каталога %s не несёт имени типа модели прав: "+
				"проекция «роль → тип × глагол» по ней была бы ПУСТА при роли, созданной "+
				"без отказа, и ни одна полоса об этом не сказала бы (kacho#1816, IAM-CT-2-14)",
				dotted)
		}
		fgaTypeByDotted[dotted] = r.ObjectType
		// Собирается ПОЛЯМИ, а не преобразованием типа: у строки есть преемник,
		// у живой записи его не бывает (`CHECK` в схеме), и преобразование
		// молча внесло бы сюда колонку, которой у живой половины не читают.
		resources = append(resources, ResourceEntry{
			Module:     r.Module,
			Resource:   r.Resource,
			ObjectType: r.ObjectType,
		})
	}
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].Module != resources[j].Module {
			return resources[i].Module < resources[j].Module
		}
		return resources[i].Resource < resources[j].Resource
	})

	containerVerbs := make(map[string]map[string]ContainerGrant)
	grantVerbs := make(map[string]map[string]bool)
	byDotted := make(map[string][]string, len(rows.Resources))
	for _, v := range rows.Verbs {
		dotted := v.Module + "." + v.Resource
		// Глагол СНЯТОГО ресурса не считается. В базе согласие держит внешний
		// ключ, но читатель обязан быть верен и на строках, пришедших из будущей
		// формы снятия: ресурс без живой строки глаголов не объявляет.
		if !live[dotted] {
			continue
		}
		// Право на конкретное определение не входит в набор обычных глаголов
		// или контейнерных отношений. Иначе его мог бы выдать старый wildcard.
		if dotted == applyDotted && (v.Verb != apply.Verb || v.PerObject || v.ContainerParent != "" || v.IsContainer()) {
			return nil, fmt.Errorf("каталог %s.%s должен объявить отдельное право на определение", dotted, v.Verb)
		}
		// Контейнерное действие — своей картой: набор глаголов типа оно не
		// пополняет (строка ярусная), а подстановка его не достигает (Р2а).
		if v.IsContainer() {
			if containerVerbs[dotted] == nil {
				containerVerbs[dotted] = map[string]ContainerGrant{}
			}
			verb := domain.NormalizeVerb(v.Verb)
			containerVerbs[dotted][verb] = ContainerGrant{
				Verb: verb, ParentType: v.ContainerParent, Relation: v.ContainerRelation,
			}
		}
		// ЯРУСНАЯ строка в набор типа НЕ ВХОДИТ, и это несущее место, а не
		// фильтр для порядка. Набор типа — то, по чему материализуются кортежи
		// (`GrantedVerbs` → `role_verb` → реконсайлер); пропустить сюда
		// авторский глагол без пообъектного отношения значило бы вернуть
		// `v_create`, снятый с 23 типов осознанно (kacho#1863, замер снятия — в
		// `verb-create-withdrawal.md`).
		//
		// Строка при этом ОСТАЁТСЯ в `rows.Verbs` и остаётся живой: по ней
		// резолвится ключ объявления правила, и в этом смысл разделения — ключ
		// судит авторский словарь, набор типа остаётся пообъектным.
		if !v.PerObject && !v.IsContainer() {
			for _, named := range authzmap.GrantAuthoringVerbs(v.Module, v.Resource) {
				if named == v.Verb {
					if grantVerbs[dotted] == nil {
						grantVerbs[dotted] = map[string]bool{}
					}
					grantVerbs[dotted][named] = true
				}
			}
		}
		if !v.PerObject {
			continue
		}
		byDotted[dotted] = append(byDotted[dotted], v.Verb)
	}

	// СНЯТАЯ половина. Строка БЕЗ преемника не выбрасывается: она остаётся
	// снятой, и промолчать о ней значило бы скрыть от арендатора, что ресурс
	// снят вовсе. Пустое поле преемника означает «не назван» и отличимо от
	// отсутствия записи: отсутствие обязано быть представимо ОТДЕЛЬНО от
	// значения, иначе оно лжёт (kacho#1814, IAM-SUC-05a; приёмка —
	// docs/engineering/acceptance/retired-resource-names-its-successor.md).
	retired := make([]RetiredEntry, 0, len(h.Retired.Resources))
	for _, r := range h.Retired.Resources {
		retired = append(retired, RetiredEntry{
			Module:       r.Module,
			Resource:     r.Resource,
			SupersededBy: r.SupersededBy,
		})
	}
	// Порядок ЗНАЧИМ и закреплён точечным ключом: перечень читает человек,
	// разбирающий отказ, а не машина, сверяющая множества. Порядок чтения из
	// базы им не является — он определяется планом запроса.
	sort.Slice(retired, func(i, j int) bool {
		if retired[i].Module != retired[j].Module {
			return retired[i].Module < retired[j].Module
		}
		return retired[i].Resource < retired[j].Resource
	})

	childRegistrations, childRegistrationParents, err := childRegistrationPolicies(rows.Resources, containerVerbs)
	if err != nil {
		return nil, err
	}
	f := &Facts{
		verbsByFGAType:           make(map[string][]string, len(byDotted)),
		verbsByDotted:            byDotted,
		modules:                  modules,
		moduleOrder:              moduleOrder,
		fgaTypeByDotted:          fgaTypeByDotted,
		resources:                resources,
		retired:                  retired,
		containers:               containersOf(rows.Resources),
		containerVerbs:           containerVerbs,
		grantVerbs:               grantVerbs,
		childRegistrations:       childRegistrations,
		childRegistrationParents: childRegistrationParents,
	}
	for dotted, verbs := range byDotted {
		// Имя типа есть у КАЖДОЙ живой строки: строка без него отвергнута выше,
		// а глагол снятого ресурса отсеян отбором `live` до сюда. Значит промах
		// здесь невозможен by construction, и ветви «не нашлось» тут больше нет —
		// она объявляла бы состояние, которого не бывает.
		fgaType := fgaTypeByDotted[dotted]
		sort.Strings(verbs)
		f.verbsByFGAType[fgaType] = verbs
	}
	f.common, f.all = vocabularies(f.verbsByFGAType)
	f.materializableDotted = f.buildMaterializableTypes()
	labelResources := make([]AccessLabelResource, 0, len(rows.Resources))
	for _, row := range rows.Resources {
		labelResources = append(labelResources, AccessLabelResource{
			Module: row.Module, Resource: row.Resource, ModelType: row.ObjectType,
			ParentTypes: row.ParentTypes, ParentNames: row.ParentNames,
		})
	}
	f.externalAccessLabelResources = ExternalAccessLabelResources(labelResources, func(module, resource string) bool {
		dotted := module + "." + resource
		i := sort.SearchStrings(f.materializableDotted, dotted)
		return f.IsKnownModule(module) && !f.IsRetiredResource(dotted) && len(f.verbsByDotted[dotted]) != 0 &&
			i < len(f.materializableDotted) && f.materializableDotted[i] == dotted
	})
	return f, nil
}

// vocabularies — ПЕРЕСЕЧЕНИЕ и ОБЪЕДИНЕНИЕ наборов живых типов.
//
// Вопросы разные, и путать их нельзя: «что даёт ЛЮБОЙ ресурс» против «что бывает
// вообще». Первый спрашивает публичное поле каталога, второй — запасной набор
// для якоря без собственного (кластер). Пока наборы типов совпадали, обе
// величины были одним числом, и вызывающему, которому нужно «всё», доставалось
// пересечение — по совпадению, а не по существу.
func vocabularies(byType map[string][]string) (common, all []string) {
	var inter map[string]bool
	union := map[string]bool{}
	for _, set := range byType {
		if len(set) == 0 {
			continue
		}
		in := make(map[string]bool, len(set))
		for _, v := range set {
			in[v] = true
			union[v] = true
		}
		if inter == nil {
			inter = in
			continue
		}
		for v := range inter {
			if !in[v] {
				delete(inter, v)
			}
		}
	}
	common = make([]string, 0, len(inter))
	for v := range inter {
		common = append(common, v)
	}
	all = make([]string, 0, len(union))
	for v := range union {
		all = append(all, v)
	}
	sort.Strings(common)
	sort.Strings(all)
	return common, all
}

// IsKnownModule — членство модуля в ЖИВОМ каталоге. Реализует
// `domain.ModuleSet`: домен набора не знает и получает его отсюда.
//
// # Почему ответ берётся у снимка, а не у запроса к базе
//
// Каталог мал и меняется реже всего в схеме, а спрашивают его на горячем пути
// создания и правки роли. Запрос на каждом обращении оплачивался бы запросом
// арендатора. Отставание при этом ОГРАНИЧЕНО и НАЗВАНО — оно равно периоду
// обновления снимка, задаваемому профилем развёртывания (см. [Snapshot]), а не
// сроку жизни процесса: снятие модуля доезжает до пути запроса за один период,
// без перезапуска.
//
// Подстановочный знак `*` модулем НЕ является: строки с таким именем в каталоге
// нет и быть не может (`catalog_module_nonempty` плюс грамматика имени), а
// разрешает его политика правила, а не набор.
func (f *Facts) IsKnownModule(module string) bool {
	_, ok := f.modules[module]
	return ok
}

// Modules — ЖИВЫЕ модули каталога, отсортированно. Возвращается КОПИЯ: снимок
// вызывающему не принадлежит.
func (f *Facts) Modules() []string {
	out := make([]string, len(f.moduleOrder))
	copy(out, f.moduleOrder)
	return out
}

// Resources — ЖИВЫЕ пары каталога в порядке точечного ключа.
//
// Отдаётся КОПИЯ по той же причине, что и у `Modules`: перечень принадлежит
// неизменяемому факту, и сортировка на месте у вызывающего испортила бы снимок
// для всех остальных.
func (f *Facts) Resources() []ResourceEntry {
	out := make([]ResourceEntry, len(f.resources))
	copy(out, f.resources)
	return out
}

// RetiredResources — СНЯТЫЕ пары каталога в порядке точечного ключа, каждая со
// своим преемником.
//
// Отдаётся КОПИЯ по той же причине, что у `Resources`: перечень принадлежит
// неизменяемому факту, и сортировка на месте у вызывающего испортила бы снимок
// для всех остальных.
//
// Пустой перечень означает «снятого нет» — и означает это ТОЛЬКО у факта,
// собранного из обеих половин. Факт, которому снятую половину не подали (разовый
// пересчёт, фикстура), о снятии не высказывается вовсе; единственный читатель
// этого перечня — витрина разрешений, и она берёт факт у снимка, а снимок
// получает обе половины позиционно.
func (f *Facts) RetiredResources() []RetiredEntry {
	out := make([]RetiredEntry, len(f.retired))
	copy(out, f.retired)
	return out
}

// IsRetiredResource reports when an exact dotted catalog key has been retired.
func (f *Facts) IsRetiredResource(dotted string) bool {
	module, resource, ok := strings.Cut(dotted, ".")
	if !ok {
		return false
	}
	i := sort.Search(len(f.retired), func(i int) bool {
		r := f.retired[i]
		return r.Module > module || (r.Module == module && r.Resource >= resource)
	})
	return i < len(f.retired) && f.retired[i].Module == module && f.retired[i].Resource == resource
}

// FGAObjectType — имя типа МОДЕЛИ ПРАВ для точечного имени каталога
// («vpc.network» → «vpc_network»), по ЖИВЫМ строкам; ok=false у ресурса, чья
// строка снята либо которого в каталоге нет вовсе.
//
// Это тот же вопрос, что задавал `authzmap.FGAObjectType`, и та же закрытость:
// незнакомая пара обязана дать ok=false, а НЕ произвольный тип модели. Отличие
// одно и оно несущее — ИСТОЧНИК. Порождённая сборкой таблица закрывала
// направление СНЯТИЯ и не закрывала ЗАВЕДЕНИЕ: тип, которого сборка не знала,
// получал «не найдено», и вызывающий пропускал его молча при роли, созданной без
// отказа (kacho#1816, IAM-CT-2-14).
//
// Вторым переходником это не является: соответствие не вычисляется, а читается
// из строки, куда его положил манифест модуля.
func (f *Facts) FGAObjectType(dotted string) (string, bool) {
	fgaType, ok := f.fgaTypeByDotted[dotted]
	return fgaType, ok
}

// HasResourceType reports whether a live resource declares the object type.
func (f *Facts) HasResourceType(objectType string) bool {
	for _, resource := range f.resources {
		if resource.ObjectType == objectType {
			return true
		}
	}
	return false
}

// HasObjectVerb reports whether the exact live resource declares this per-object verb.
func (f *Facts) HasObjectVerb(dotted, verb string) bool {
	verbs := f.verbsByDotted[dotted]
	i := sort.SearchStrings(verbs, verb)
	return i < len(verbs) && verbs[i] == verb
}

// HasModuleObjectVerb checks a live per-object verb on a model type owned by module.
func (f *Facts) HasModuleObjectVerb(module, objectType, verb string) bool {
	first := sort.Search(len(f.resources), func(i int) bool { return f.resources[i].Module >= module })
	for _, resource := range f.resources[first:] {
		if resource.Module != module {
			break
		}
		if resource.ObjectType == objectType && f.HasObjectVerb(module+"."+resource.Resource, verb) {
			return true
		}
	}
	return false
}

// VerbsOfType — ГЛАГОЛЫ, объявленные ЖИВЫМ типом, отсортированно; nil у типа,
// чья строка снята либо которого в каталоге нет вовсе (`cluster`).
//
// Возвращается КОПИЯ: значение снимка вызывающему не принадлежит, а испортить
// его он мог бы одной сортировкой на месте.
func (f *Facts) VerbsOfType(fgaType string) []string {
	set := f.verbsByFGAType[fgaType]
	if len(set) == 0 {
		return nil
	}
	out := make([]string, len(set))
	copy(out, set)
	return out
}

// CommonVerbVocabulary — глаголы, общие ДЛЯ ВСЕХ живых глагольных типов.
func (f *Facts) CommonVerbVocabulary() []string {
	out := make([]string, len(f.common))
	copy(out, f.common)
	return out
}

// AllVerbVocabulary — глаголы, которые объявляет ХОТЬ ОДИН живой глагольный тип.
func (f *Facts) AllVerbVocabulary() []string {
	out := make([]string, len(f.all))
	copy(out, f.all)
	return out
}

// RolePreviewLookup — резолв набора глаголов ПАРЫ каталога для превью роли
// (kacho#1994).
//
// Пара переводится в имя типа МОДЕЛИ по ЖИВОЙ строке, и набор берётся у неё же.
// Прежде перевод делала таблица, ПОРОЖДЁННАЯ СБОРКОЙ: тип, заведённый применением
// манифеста в работающем процессе, она не резолвила, и вызывающий брал запасной
// набор — глаголы ВСЕЙ платформы.
//
// # Запасной набор ОСТАЁТСЯ, и он тут же
//
// Правило, не адресующее ни одного типа (форма `*.*` роли-суперпользователя),
// своего набора не имеет by construction: перечислить ресурсы подстановки домену
// нечем. Пустое превью читалось бы как «роль ничего не даёт», поэтому такая пара
// получает ОБЪЕДИНЕНИЕ наборов живых типов.
//
// Объединение, а НЕ пересечение: пересечение сужается, когда какой-нибудь тип
// снимает у себя глагол, — и роль `*.*` начинала бы обещать меньше, чем даёт, от
// правки, к ней не относящейся (наблюдалось при kacho#1189).
//
// Оба ответа приходят из ОДНОГО факта: взяв набор типа отсюда, а запасной у
// другого источника, вызывающий получил бы превью, собранное из двух снимков.
func (f *Facts) RolePreviewLookup() domain.TypeVerbLookup {
	return domain.WithCommonFallback(
		func(module, resource string) ([]string, bool) {
			fgaType, ok := f.FGAObjectType(module + "." + resource)
			if !ok {
				return nil, false
			}
			verbs := f.VerbsOfType(fgaType)
			if len(verbs) == 0 {
				return nil, false
			}
			return verbs, true
		},
		f.AllVerbVocabulary(),
	)
}

// GrantedVerbs — глаголы, которые правило с авторскими глаголами `authored` даёт
// НА ТИПЕ `fgaType`.
//
// Предикат ОДИН на обе стороны и живёт у владельца правила
// (`authzmap.GrantedVerbsWithDeclared`); отсюда приходит единственный факт,
// который зависит от каталога, — объявляет ли ЖИВОЙ тип набор глаголов вообще.
// Повторить вычисление здесь значило бы завести второе место об одном предмете:
// ровно так роль-администратор однажды давала движку всё, а проекции — ничего.
func (f *Facts) GrantedVerbs(fgaType string, authored, typeVerbs []string, policy domain.RulePolicy) []string {
	if fgaType == grantcapability.AccessLabelObjectType {
		return nil
	}
	return authzmap.GrantedVerbsWithDeclared(fgaType, len(f.verbsByFGAType[fgaType]) > 0,
		authored, typeVerbs, policy)
}

// RoleVerbsFromSelectors — проекция «тип × глагол» из тех же селекторов,
// которыми роль материализуется, по ЖИВОМУ каталогу.
//
// Тип в проекции остаётся ТОЧЕЧНЫМ — тем же, каким он назван в селекторах и
// каким его читает вердикт (`role_verb.object_type`); набор глаголов
// спрашивается по имени МОДЕЛИ, поэтому перевод делается здесь ровно один раз.
//
// НАПРАВЛЕНИЙ ДВА, и оба обязаны быть верны по живым строкам:
//
//   - СНЯТИЕ: тип, чья строка снята, пар не даёт. Пара по снятому типу дошла бы
//     до внешнего ключа `role_verb_type_fk` и была бы им отвергнута, то есть
//     отказ пришёл бы ЧУЖОЙ полосой (IAM-CT-2-06);
//   - ЗАВЕДЕНИЕ: тип, заведённый применением манифеста в РАБОТАЮЩЕМ процессе,
//     пары даёт. Пока переходник спрашивался у таблицы, порождённой сборкой,
//     этого не было: незнакомый ей тип пропускался молча, и арендатор не получал
//     ничего при роли, созданной без отказа (IAM-CT-2-14).
//
// Порознь каждое направление выполнимо портом, который не производит пар
// НИКОГДА, — поэтому утверждаются оба.
//
// Проекция роли есть ОБЪЕДИНЕНИЕ глаголов её правил (`GrantSelectors`): одно
// вычисление на обе стороны, и разойтись роль с правилом не может.
func (f *Facts) RoleVerbsFromSelectors(selectors []domain.RuleSelector, policy domain.RulePolicy) []domain.RoleVerb {
	seen := make(map[domain.RoleVerb]bool)
	out := make([]domain.RoleVerb, 0, len(selectors))
	for _, sel := range f.GrantSelectors(selectors, policy) {
		for _, dotted := range sel.ObjectTypes {
			for _, verb := range sel.Grants[dotted] {
				pair := domain.RoleVerb{ObjectType: dotted, Verb: verb}
				if seen[pair] {
					continue
				}
				seen[pair] = true
				out = append(out, pair)
			}
		}
	}
	return out
}

// GrantSelectors — селекторы с глаголами, которые каждое ПРАВИЛО даёт на каждом
// своём типе (`RuleSelector.Grants`), по живому каталогу (kaname#878).
//
// Решение о доступе судит глагол ПО ПРАВИЛУ: объект получает глагол только от
// того правила, чей селектор его выбрал. Проекция роли (`RoleVerbsFromSelectors`)
// — объединение этих наборов; держать глагол на уровне роли и охват на уровне
// правила значило бы сочетать глагол одного правила с охватом другого.
//
// Тип, которого живой каталог не знает либо которому правило не даёт ни одного
// глагола, ключа не получает: «тип есть в охвате, глаголов нет» и «типа нет»
// для решения одинаковы — глагола нет. Карта при этом НЕ nil и у такого
// селектора: nil означает «не вычислено», и писатель его отвергает.
//
// Возвращаются КОПИИ: вход вызывающему принадлежит, и портить его заполнением на
// месте нельзя.
//
// policy — политика роли-владельца селекторов ([domain.PolicyOfRole]): от неё
// зависит, влечёт ли правка удаление (kaname#1006), поэтому карта есть функция
// отпечатка правила, каталога И владельца роли.
func (f *Facts) GrantSelectors(selectors []domain.RuleSelector, policy domain.RulePolicy) []domain.RuleSelector {
	out := make([]domain.RuleSelector, len(selectors))
	for i, sel := range selectors {
		grants := make(map[string][]string, len(sel.ObjectTypes))
		for _, dotted := range sel.ObjectTypes {
			if _, done := grants[dotted]; done || dotted == "" {
				continue
			}
			fgaType, ok := f.FGAObjectType(dotted)
			if !ok {
				continue
			}
			verbs := f.GrantedVerbs(fgaType, sel.Verbs, f.VerbsOfType(fgaType), policy)
			if len(verbs) == 0 {
				continue
			}
			grants[dotted] = verbs
		}
		sel.Grants = grants
		out[i] = sel
	}
	return out
}

// containersOf — сведения о публичном чтении детям по каждому живому типу.
//
// Связь «ребёнок → контейнер» читается из указателей строки ребёнка: тип модели
// контейнера стоит среди её `ParentTypes`. Точечное имя контейнера восстанавливается
// по имени типа модели его же строки — переходник тот же, что у
// [Facts.FGAObjectType], в обратную сторону, и читается он из тех же строк.
func containersOf(rows []ResourceRow) map[string]containerFact {
	dottedByFGA := make(map[string]string, len(rows))
	out := make(map[string]containerFact, len(rows))
	for _, r := range rows {
		dotted := r.Module + "." + r.Resource
		dottedByFGA[r.ObjectType] = dotted
		c := out[dotted]
		c.module = r.Module
		c.declared = r.PublicReadToChildren
		out[dotted] = c
	}
	for _, r := range rows {
		for _, pt := range r.ParentTypes {
			parent, ok := dottedByFGA[pt]
			if !ok {
				continue
			}
			c := out[parent]
			c.children = append(c.children, ResourceEntry{Module: r.Module, Resource: r.Resource, ObjectType: r.ObjectType})
			out[parent] = c
		}
	}
	for k, c := range out {
		sort.Slice(c.children, func(i, j int) bool {
			if c.children[i].Module != c.children[j].Module {
				return c.children[i].Module < c.children[j].Module
			}
			return c.children[i].Resource < c.children[j].Resource
		})
		out[k] = c
	}
	return out
}

// PublicReadChildren — точечные типы, которым передаёт публичное чтение тип
// `dotted`: дети ТОГО ЖЕ модуля, если тип объявлен контейнером; nil, если не
// объявлен либо в каталоге его нет.
//
// Ребёнок чужого модуля наследования не получает (Р9 «Способ», допущение автора
// приёмки): его блок не несёт `public_reader from <указатель>`, и открывать
// по нему контейнер значило бы писать отношение, которого никто не читает.
func (f *Facts) PublicReadChildren(dotted string) []string {
	c, ok := f.containers[dotted]
	if !ok || !c.declared {
		return nil
	}
	var out []string
	for _, ch := range c.children {
		if ch.Module == c.module {
			out = append(out, ch.Module+"."+ch.Resource)
		}
	}
	return out
}

// ContainerVerb — контейнерное действие `verb` ресурса `dotted` (точечное имя
// каталога) и отношение на родителе, которое оно даёт; ok=false — действие не
// контейнерное либо ресурса в каталоге нет (kaname#1003, Р2а).
//
// Подстановка `*` здесь ничем не является: контейнерное действие называется
// только поимённо, и вопрос о `*` отвечает «нет».
func (f *Facts) ContainerVerb(dotted, verb string) (ContainerGrant, bool) {
	if f == nil {
		return ContainerGrant{}, false
	}
	g, ok := f.containerVerbs[dotted][domain.NormalizeVerb(verb)]
	return g, ok
}

// ContainerGrants — отношения на родителе, которые правило {module, resources,
// verbs} даёт ПОИМЁННО названными контейнерными действиями, в порядке ресурсов и
// действий правила (kaname#1003, Р2а). Подстановка в ресурсе или действии
// контейнерного действия не достигает: такое правило не даёт ничего.
func (f *Facts) ContainerGrants(module string, resources, verbs []string) []ContainerGrant {
	var out []ContainerGrant
	for _, res := range resources {
		if res == "*" || module == "*" {
			continue
		}
		for _, v := range verbs {
			if g, ok := f.ContainerVerb(module+"."+res, v); ok {
				out = append(out, g)
			}
		}
	}
	return out
}

// GrantVerb подтверждает живую каталожную authoring пару, не leaf-отношение.
func (f *Facts) GrantVerb(dotted, verb string) bool {
	return f != nil && f.grantVerbs[dotted][domain.NormalizeVerb(verb)]
}
