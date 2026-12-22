// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest

import (
	"fmt"
	"strings"
)

// delivery.go — чтение манифестов, ДОСТАВЛЕННЫХ работающей службе (задача kacho#1875).
//
// # Чем это отличается от CheckTree, стоящего рядом
//
// CheckTree судит ДЕРЕВО РАЗРАБОТКИ: его зовёт инструмент, ему нужен перечень
// находок целиком, и три исхода он отдаёт кодом возврата оболочке. Здесь предмет
// другой — КАТАЛОГ ДОСТАВКИ, смонтированный посадкой, — и вызывающий у него
// один: старт службы, которому нужен не перечень, а ответ «пускать ли». Поэтому
// обход переиспользуется целиком, а превращение его исхода в отказ живёт здесь,
// а не расползается по композиционному корню.
//
// # Почему ИМЯ файла здесь судится иначе, чем в дереве (задача kacho#1901)
//
// В дереве манифест опознаётся базовым именем `manifest.yaml`: рядом лежат чужие
// документы, и судить их нашей формой значило бы выдавать находку там, где её
// никто не писал. В каталоге доставки чужих документов НЕТ: всё, что там лежит,
// положила посадка, а имя файла есть КЛЮЧ ConfigMap, а не имя из дерева.
//
// И это не вкус, а единственная исполнимая форма. Замерено kubectl, обе стороны:
//
//	$ kubectl create configmap probe \
//	    --from-file=iam/manifest.yaml=manifest.yaml --dry-run=client -o yaml
//	error: "iam/manifest.yaml" is not a valid key name for a ConfigMap: a valid
//	  config key must consist of alphanumeric characters, '-', '_' or '.'
//
//	$ kubectl create configmap probe --from-file=manifest.yaml \
//	    --from-file=services/vpc/manifest.yaml --dry-run=client -o yaml
//	error: cannot add key "manifest.yaml", another key by that name already exists
//	  in Data for ConfigMap "probe"
//
// То есть в одном ConfigMap ключа `manifest.yaml` может быть только ОДИН, а
// подкаталога `<модуль>/` не может быть вовсе. Подкаталог через `items[].path`
// тоже не выручает: том кладёт полезную нагрузку в каталог с ведущими точками, а
// на верхнем уровне оставляет СИМВОЛЬНУЮ ССЫЛКУ на первый сегмент пути, — обход
// ссылки не разыменовывает и вглубь не идёт (замер — в deliverymount_test.go).
//
// Требуя имени `manifest.yaml`, доставка требовала входа, которого не бывает: та
// самая «неисполнимая возможность», только не в поле
// запроса, а в форме доставки.
//
// Следствие названо прямо: посторонний ключ в каталоге доставки — НАХОДКА, а не
// то, что читатель вправе молча пропустить. Файл, доставленный и невидимый
// читателю, есть ровно тот класс, ради которого доставка заводилась.
//
// # Почему пустой каталог — ОТКАЗ, а не «модулей нет»
//
// Принято `kacho#1034` дословно: отсутствие файла манифеста снятием НЕ является.
// Причина названа в `kacho#1027`: системе неизвестна ПРИЧИНА отсутствия — удаление,
// конфликт слияния, неполный ConfigMap и откат правки выглядят одинаково. Пустой
// каталог, прочитанный как «платформа ничего не объявляет», сделал бы сорванное
// монтирование неотличимым от снятия всех модулей разом — и это состояние
// приезжало бы не отказом, а тишиной.
//
// # Почему отказ, а не мягкий проход
//
// Мягкий проход дал бы контроль, не отказавший ни разу за свою жизнь
// (§Hardening, п. 8): сорванная доставка выглядела бы снаружи как
// «прав не выдали». Здесь она выглядит как «служба не поднялась и сказала,
// почему».

// Modules — имена модулей, объявленные ПРОЧИТАННЫМИ манифестами, в порядке
// путей обхода.
//
// Перепись, а не поиск: величина печатается вызывающим рядом с числом
// прочитанного, иначе «доставлено шесть манифестов» не отличается от
// «доставлено шесть копий одного».
func (r CheckReport) Modules() []string {
	out := make([]string, 0, len(r.Manifests))
	for _, m := range r.Manifests {
		out = append(out, m.Module)
	}
	return out
}

// LoadDelivered читает каталог доставки и превращает исход обхода в решение о
// старте: отчёт возвращается ВСЕГДА (перепись печатается и на отказе), ошибка —
// на всяком исходе, кроме годного.
//
// Отчёт отдаётся и при ошибке намеренно: без переписи «доставка сорвана» не
// отличается от «каталог прочитан, и он пуст», а чинятся эти два состояния
// по-разному.
// Набор модулей, известный вызывающему (живые строки каталога), вносится
// опциями и ДОБАВЛЯЕТСЯ к объявлениям самой доставки — moduleset.go.
func LoadDelivered(root string, opts ...LoadOption) (CheckReport, error) {
	report := CheckDelivery(root, opts...)
	return report, deliveredReportError(root, report)
}

// Contract is selected by the operator, never by a delivered document.
type Contract string

// ContractCurrent requires numbered deliveries with the current registry blocks.
const ContractCurrent Contract = "current"

func (c Contract) Validate() error {
	if c != "" && c != ContractCurrent {
		return fmt.Errorf("manifests.contract: expected current or an unset value")
	}
	return nil
}

// DeliveredDocument связывает разобранный манифест с точными байтами его
// единственного чтения. Path относителен корню доставки; Bytes не нормализованы.
type DeliveredDocument struct {
	Manifest *Manifest
	Bytes    []byte
	Path     string
}

// LoadDeliveredDocuments проверяет доставку тем же обходом и загрузчиком,
// что LoadDelivered. Старые документы без revision допустимы и возвращаются
// без переписывания. Ссылки projected volume разрешаются только внутри root.
// При любом отказе документы не возвращаются, даже если часть прошла проверку.
// Согласованность байтов и Manifest обеспечивается одним чтением каждого файла;
// атомарный снимок нескольких файлов при обновлении тома этот API не обещает.
func LoadDeliveredDocuments(root string, opts ...LoadOption) ([]DeliveredDocument, error) {
	documents, _, err := LoadDeliveredDocumentsWithReport(root, opts...)
	return documents, err
}

// LoadDeliveredDocumentsWithReport keeps the original bytes and the census
// of the same traversal. Rejected deliveries expose only the census.
func LoadDeliveredDocumentsWithReport(root string, opts ...LoadOption) ([]DeliveredDocument, CheckReport, error) {
	var documents []DeliveredDocument
	report := readAndJudgeWithDocuments(root, listManifestsOnDisk(root, isDeliveredManifestName), ReferentShippedTable,
		func(path string, data []byte, m *Manifest) {
			documents = append(documents, DeliveredDocument{Manifest: m, Bytes: data, Path: path})
		}, opts...)
	if err := deliveredReportError(root, report); err != nil {
		return nil, report, err
	}
	return documents, report, nil
}

func deliveredReportError(root string, report CheckReport) error {
	switch report.ExitCode() {
	case CheckOK:
		return nil
	case CheckVoid:
		return fmt.Errorf(
			"каталог доставки %s не дал НИ ОДНОГО манифеста (осмотрено файлов %d) — "+
				"отсутствие манифеста снятием модуля НЕ является: причина отсутствия "+
				"службе неизвестна, и сорванное монтирование выглядит отсюда так же, "+
				"как снятие всех модулей разом; проверьте источник манифестов у посадки",
			root, report.PathsSeen)
	default:
		return fmt.Errorf(
			"каталог доставки %s: манифестов прочитано %d, находок %d:\n\t%s",
			root, report.ManifestsRead, len(report.Findings),
			strings.Join(report.Findings, "\n\t"))
	}
}

// CheckDelivery обходит КАТАЛОГ ДОСТАВКИ: читает каждую доставленную запись,
// кроме служебных записей тома, и судит её тем же Load, что и манифест дерева.
//
// Отдельная точка входа, а не флаг у CheckTree: у полос разные вызывающие и
// разные предметы, и вызывающий не должен выбирать поведение булевым аргументом,
// смысл которого читается только по объявлению.
func CheckDelivery(root string, opts ...LoadOption) CheckReport {
	// Референт — ЗАКРЫТАЯ ТАБЛИЦА, и это не умолчание: доставка есть
	// ПОТРЕБЛЕНИЕ. Таблица к этому моменту уже произведена и вкомпилирована в
	// бинарь, поэтому манифест, назвавший тип вне неё, не работает никак —
	// селектор роли адресовал бы несуществующий тип и не дал бы ни одного
	// пообъектного права, молча. Смена референта в порождающем проходе
	// (kacho#1930) старту службы не отнимает НИЧЕГО: он идёт этой полосой.
	return walkManifestsOnDisk(root, isDeliveredManifestName, ReferentShippedTable, opts...)
}
