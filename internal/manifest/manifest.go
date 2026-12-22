// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package manifest — форму манифеста домена судит ОДИН исполнитель: разбор в
// Go-структуры плюс `Decoder.KnownFields(true)` (задача kacho#1088, приёмка
// docs/engineering/acceptance/module-manifest-seed-contract.md,
// далее module-manifest-resources-roles-deprecated.md — задача kacho#1778).
//
// Манифест — то, что домен объявляет платформе: чем он является и что у него
// есть в системном аккаунте платформы. Эта под-фаза описывает ОБОЛОЧКУ (`apiVersion`,
// `module`) и раздел `seed` целиком — служебные записи, группы, выдачи и
// вступления в чужие группы.
//
// # Почему один судья, а не схема плюс структуры
//
// Библиотеки JSON Schema для Go в дереве нет ни одной, и заводить её значило бы
// завести ДВА места об одном предмете — схему и структуру, — за согласием которых
// не следит ничто. Разошлись бы они молча и ровно там, где расхождение не видно:
// оба отвечают «валидно» на валидном входе, а расходятся только на невалидном.
//
// Опубликованная схема остаётся КОНТРАКТОМ для автора манифеста и его редактора,
// а не вторым судьёй; их согласие держит отдельная проба равенства множеств
// (MOD-MF-21), а не надежда.
//
// # Почему загрузчик живёт внутри services/iam, а не в pkg/
//
// Манифест адресован iam (`apiVersion: iam/v1`), и ТАБЛИЦА ТИПОВ ОБЪЕКТА
// принадлежит iam — `authzmap.DottedType()` (resources.go). Из `pkg/` тот же
// вызов не собирается (правило видимости `internal`), и загрузчику пришлось бы
// нести ВТОРУЮ копию таблицы — ровно то, что запрещено абзацем выше.
//
// ЗДЕСЬ ДОВОДОМ СТОЯЛ НАБОР МОДУЛЕЙ (`authzmap.CatalogSeedModules()`), и он
// пережил свой предмет: набор РАЗОМКНУТ (moduleset.go), загрузчик его больше не
// спрашивает вовсе. На место того довода встал тип объекта — и УСЛОВИЕ, которым
// прежняя редакция оговаривала его пересмотр, НАСТУПИЛО: таблица типов тоже
// разомкнута (objecttype.go), членство в ней не спрашивается.
//
// Вывод при этом уцелел, и вот почему — пересмотрено, а не унаследовано:
// загрузчик по-прежнему обращается к `authzmap.DottedType()`, но спрашивает
// другое. Не «существует ли такой тип», а «не занят ли он образом под ДРУГОЙ
// строкой»: доставка вправе добавить свой тип и не вправе присвоить чужой. Одно
// обращение к таблице, принадлежащей iam, осталось — значит и вывод о доме
// загрузчика остался тем же.
//
// Здесь стояло «прод-читателей манифеста вне `services/iam` сегодня ноль;
// появится второй — переезжает ФОРМА». Утверждение было верно в узком чтении
// (структуры и разбор этого пакета снаружи не зовёт никто — и не может: правило
// видимости `internal` это запрещает by construction, поэтому утверждение и не
// стареет) и ложно в том, как оно написано: ДОКУМЕНТ `services/*/manifest.yaml`
// вне iam читают трое — судья гигиены дерева, производитель ConfigMap и его
// оболочка. Числа момента здесь больше нет: оно устарело бы снова и снова молча.
//
// И предсказание не сбылось: второй читатель появился, а переехала не форма —
// переехало СОГЛАШЕНИЕ ОБ ИМЕНИ. Оно живёт в `pkg/modulemanifest` единственным
// объявлением, знающим ОБЕ формы имени (в дереве и в доставке), и держится
// гейтом дерева, а не этой строкой (задача kacho#1934).
//
// # Загрузчик не спрашивает о членстве модуля НИ КАНОН, НИ строки (размыкание)
//
// Здесь стояло «загрузчик спрашивает КАНОН, а не живые строки — и это решение
// (kacho#1927)», и оно пережило свой предмет. Канон членства был перечнем, ПОРОЖДЁННЫМ
// СБОРКОЙ из манифестов нашего дерева, поэтому оператор чужого облака не мог
// объявить свой модуль ни при каком входе.
//
// Сегодня об имени модуля загрузчик судит ФОРМУ и только её; членство модулей,
// названных правилами ролей, судит набор, объявленный САМИМ обходом плюс
// внесённый вызывающим ([WithModuleSet]) — moduleset.go, там же разобрано,
// почему объявления обхода и есть полный перечень модулей установки.
//
// Что от прежнего довода остаётся нормой: вердикт загрузчика не вправе быть
// функцией чужого состояния — его зовут ТРОЕ, и двое из них оснастка дерева
// (`tools/modulemanifestcheck`, `modelrender.Sweep`), у которой базы нет by
// construction. Поэтому живые строки каталога загрузчик не добывает САМ, а
// принимает портом от того вызывающего, у кого они есть.
//
// Живость модуля по-прежнему судится там, где она наблюдаема, — на пути запроса
// (`catalog.Facts.IsKnownModule`).
//
// # Два свойства, которые держатся ЗДЕСЬ, а не в валидаторе связности
//
// Первое — неизвестный ключ. `KnownFields(true)` называет и поле, и номер строки
// на любой глубине; замер, из которого свойство выведено, дал
// `line 7: field clazz not found in type verb` на глубине 3.
//
// Второе — ключ-НЕ-строка, и оно тем более не может ждать связности: к тому
// моменту предмета уже нет. Типизированная цель `map[string]map[string]string`
// приводит ключ `true` к строке `"true"` с `err == nil`, а нетипизированная карта
// схлопывает `null:` и `~:` в один ключ, теряя одно значение без единого
// признака. Поэтому тип ключа судится по ТЕГУ узла разбора — см. keys.go.
//
// # Разделов ЧЕТЫРЕ, и все четыре описаны
//
// Оболочка плюс `resources` (что модуль объявляет платформе о своих правах),
// `roles` (роли аккаунта и проекта), `deprecatedVerbs` (принимаем на чтении, не
// производим) и `seed` (что модуль объявляет о своих платформенных субъектах —
// ОБЪЯВЛЯЕТ, а не заводит: см. прозу типа Seed). Каждый живёт в своём
// файле пакета — resources.go, roles.go, deprecated.go — вместе со своим
// разбором и своими отказами.
//
// Неизвестный раздел отвергается `KnownFields(true)`: он называет и ключ, и
// номер строки. Молча принять и выбросить нельзя — вызывающий получил бы успех
// и уверенность, что его раздел применён.
package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Отказы различаются не ради красоты: «документ не той формы», «ключ не строка»,
// «раздел ещё не описан» и «модуль вне набора» чинятся разными правками разными
// людьми, и вызывающий (цель сборки, проверяющая дерево) вправе их различать.
var (
	// ErrEmptyDocument — на входе нет документа вовсе: пусто либо одни
	// комментарии. Не то же, что манифест без разделов.
	ErrEmptyDocument = errors.New("manifest: empty document")
	// ErrMultipleDocuments — в потоке больше одного документа. Манифест — один
	// документ: второй молча не читался бы никем.
	ErrMultipleDocuments = errors.New("manifest: multiple documents in one stream")
	// ErrRootNotMapping — корень документа не отображение.
	ErrRootNotMapping = errors.New("manifest: document root is not a mapping")
	// ErrNonStringKey — ключ отображения не является строкой (см. keys.go).
	ErrNonStringKey = errors.New("manifest: mapping key is not a string")
	// ErrShape — документ не ложится на объявленную форму: неизвестное поле либо
	// значение не того типа. Несёт сообщение библиотеки, называющее поле и строку.
	ErrShape = errors.New("manifest: document does not match the declared shape")
	// ErrSeedDeclaredNull — ключ `seed` объявлен без значения.
	//
	// Отдельный отказ, а не молчаливое приведение к «раздела нет»: приведение
	// вернуло бы ровно ту неразличимость, ради снятия которой Seed сделан
	// указателем. Пустой посев пишется как `seed: {}`.
	ErrSeedDeclaredNull = errors.New("manifest: seed is declared with no value")
	// ErrAPIVersionRequired — оболочка не сказала, по какой версии её читать.
	ErrAPIVersionRequired = errors.New("manifest: apiVersion is required")
	// ErrUnsupportedAPIVersion — версия оболочки этому загрузчику неизвестна.
	ErrUnsupportedAPIVersion = errors.New("manifest: unsupported apiVersion")
	// ErrModuleRequired — оболочка не сказала, чей это манифест.
	ErrModuleRequired = errors.New("manifest: module is required")
	// ЗДЕСЬ СТОЯЛ `ErrUnknownModule` — «модуль вне закрытого платформенного
	// набора». Он снят ВМЕСТЕ СО СВОИМ ПРЕДМЕТОМ, а не оставлен без
	// производителя: набор модулей больше не закрыт таблицей, порождённой
	// сборкой, и отказ по канону образа невыразим. Что заняло его место —
	// [ErrMalformedModule] (форма имени) и [ErrModuleCollision] (имя объявлено
	// дважды одним обходом), оба в moduleset.go.
	//
	// Сентинел, переживший своего производителя, остаётся на вид рабочим и
	// молчит навсегда (§«Гейт на класс», п. 9), поэтому он снят, а
	// не переименован.
)

// supportedAPIVersions — версии оболочки, которые этот загрузчик читает.
// Перечень попадает В ТЕКСТ ОТКАЗА: автор манифеста, ошибшийся версией, обязан
// узнать не только что ошибся, но и чем это чинить.
var supportedAPIVersions = []string{"iam/v1"}

// Manifest — оболочка манифеста домена.
//
// Раздел `seed` — УКАЗАТЕЛЬ: «модуль ничего не сеет» и «модуль объявил посев, и
// он пуст» суть разные утверждения, и вызывающий обязан их различать.
type Manifest struct {
	APIVersion string `yaml:"apiVersion"`
	Module     string `yaml:"module"`
	// RevisionKey — место ключа `revision` (номер редакции, kaname#865) в
	// строгом разборе. Значения не несёт: номер судится по узлу документа и
	// читается [Manifest.Revision] — см. revision.go.
	RevisionKey revisionKey `yaml:"revision"`
	// ClassGrantsOnlyOnContainers — ключ оболочки стадии S7 (kaname#950): модуль
	// принимает выдачу системному классу, достающую до его типов, только на
	// объявленном контейнере публичного чтения — см. classgrants.go.
	//
	// Указатель по тому же доводу, что `Resource.PublicReadToChildren`: значение
	// выражается ОДНИМ способом — ключ отсутствует либо равен true; `false`
	// отличим от отсутствия только указателем, и загрузка его отвергает (SC-80
	// (б)). Читатели спрашивают [Manifest.DeclaresClassGrantsOnlyOnContainers].
	ClassGrantsOnlyOnContainers *bool `yaml:"classGrantsOnlyOnContainers"`
	// Resources — что модуль объявляет платформе о своих правах. Раздел
	// НЕОДНОРОДЕН: часть ключей порождается из аннотаций, часть пишет человек —
	// см. resources.go.
	Resources []Resource `yaml:"resources"`
	// Roles — роли, объявленные модулем. Ярусов ТРИ — кластер, аккаунт, проект,
	// — и системность есть СЛЕДСТВИЕ яруса, а не отдельный признак: роль
	// кластерного яруса и есть системная (roles.go, §«Системность — следствие
	// яруса»).
	//
	// Здесь стояло «системную роль манифест не объявляет: её сеет применённая
	// миграция». Утверждение пережило свой предмет и противоречило соседнему
	// файлу СВОЕГО ЖЕ пакета: `roles.go` принимает кластерный ярус явно, а
	// писатель таких строк — применитель манифеста (`moduleroles`), который
	// отбирает кластерный ярус и пишет `IsSystem: true` (apply.go). Миграция
	// писателем роли модуля быть не вправе, и это держит гейт дерева
	// `internal/repohygiene/migrationnotawriterofmodulerole.go`, а не эта строка.
	//
	// Роль иного яруса применитель пропускает и считает отдельно — «ноль
	// записей» обязано быть отличимо от «нечего писать».
	Roles []Role `yaml:"roles"`

	// DeprecatedVerbs — глаголы, принимаемые на чтении и не производимые на
	// записи. Ключ карты — само имя глагола, значение — запись с предикатом
	// снятия; см. deprecated.go.
	DeprecatedVerbs map[string]DeprecatedVerb `yaml:"deprecatedVerbs"`
	Seed            *Seed                     `yaml:"seed"`

	// linkage — перепись валидатора связности, снятая при загрузке. Поле
	// неэкспортируемое и без yaml-тега: это НЕ ключ документа, а результат
	// его проверки, и обход полей структур (MOD-MF-21) его не видит.
	linkage LinkageCensus
	// rolesDeclared — БЫЛ ЛИ раздел `roles` назван документом.
	//
	// Состояний у раздела ТРИ, а не два, и различает их присутствие самого
	// ключа: «не объявлен» значит «сверять не с чем», «объявлен и пуст» —
	// «автор сказал, что ролей у него нет». Длина `Roles` их не различает: у
	// обоих она ноль.
	//
	// Нужно ПРИМЕНИТЕЛЮ, а не разбору: снятие роли, чьё объявление убрано,
	// обязано отличать намеренно пустой раздел от пропавшего ключа. Иначе
	// манифест, потерявший `roles:` (правка соседнего раздела, съехавший отступ,
	// обрезанная доставка), снял бы ВСЕ роли модуля — то самое, от чего защищает
	// решение «отсутствие файла манифеста снятием НЕ является».
	//
	// НЕэкспортированное и с методом-читателем — по образцу `linkage` выше, и по
	// той же причине: это факт о ДОКУМЕНТЕ, а не поле манифеста. Экспортируй его
	// полем — и оно попало бы в набор ключей, то есть автор смог бы соврать о
	// том, назвал ли он раздел.
	rolesDeclared bool

	// revision / revisionDeclared — номер редакции, объявленный документом, и
	// признак объявления (revision.go). Неэкспортируемые по тому же доводу,
	// что `rolesDeclared`: это факт о ДОКУМЕНТЕ, и собранный структурой
	// манифест соврать о нём не вправе.
	revision         int64
	revisionDeclared bool
	// digest — отпечаток содержимого документа (digest.go), посчитанный над
	// тем же деревом узлов, которое судил загрузчик.
	digest string
}

// Linkage — объём, осмотренный валидатором связности при загрузке.
//
// «Ноль находок» обязано быть отличимо от «ноль прочитанного»: валидатор, не
// заглянувший ни в одну выдачу, молчит ровно так же уверенно, как проверивший
// все. Число печатает потребитель загрузчика.
func (m *Manifest) Linkage() LinkageCensus { return m.linkage }

// RolesDeclared — назвал ли документ раздел `roles`. См. поле `rolesDeclared`.
func (m *Manifest) RolesDeclared() bool { return m.rolesDeclared }

// Seed — ОБЪЯВЛЕНИЕ платформенных субъектов модуля: служебных записей, групп,
// выдач и вступлений. Ни один из четырёх подразделов не обязателен: модуль без
// своих групп и без вступлений — законный случай, а не неполный манифест.
//
// # Раздел ЗАВОДИТ строки, и заводит их ПРИМЕНИТЕЛЬ на старте (kacho#2452)
//
// Здесь стояло «раздел НИЧЕГО НЕ ЗАВОДИТ: строки заводит применённая миграция»
// — верно на день записи (kacho#1948) и неверно теперь. Применитель заведён:
// `apps/kaname/moduleseed`, позван композиционным корнем после применителя
// ролей. Он читает все четыре подраздела и приводит базу к объявленному.
//
// Раздел встал в один ряд с `resources` и `roles`: у всех трёх применитель
// ЕСТЬ, и читатель, достраивающий его по аналогии, теперь прав.
//
// # Почему применитель понадобился — это не симметрия ради симметрии
//
// Пока строки заводила миграция, их заводила ВСЯКАЯ установка: миграция
// применяется везде, включая ту, где платформы нет вовсе. Самостоятельная
// служба доступа получала пять служебных ЛИЧНОСТЕЙ чужого продукта с выданными
// правами. Условием заведения строк МОДУЛЕЙ стала ДОСТАВКА манифеста — её
// кладёт зонтичный чарт платформы и не кладёт чарт самостоятельной службы.
//
// Разряд у манифестов не один (приёмка MRW-1, Р3): СВОЙ манифест службы
// доставкой не связан — он встроен в образ (`internal/servicemanifest`) и
// применяется на любой установке первым, потому что группу, в которую модули
// вступают, объявляет он. Раздел `seed` у него есть, а `serviceAccounts` и
// `joins` — нет: своей служебной записи у службы не бывает.
//
// # Что применитель НЕ делает, и это сказано, чтобы не достроили
//
// Он не СНИМАЕТ строк. Модуль, ушедший из доставки, свою личность и свои права
// сохраняет: снятие есть отзыв, а отзыв без решения хуже отсутствия отзыва.
// Это остаток, названный вслух.
//
// # Цена прежнего устройства СНЯТА
//
// Новая служебная запись, группа, выдача или вступление модуля больше не
// требуют пересборки образа службы доступа: манифест доезжает доставкой, а
// применитель — обычным перезапуском.
//
// # Сходство объявленного с живой базой по-прежнему сверяется
//
// Гейт `internal/moduleseedparity` читает живую базу и сверяет её с этим
// объявлением; после kacho#2452 он зовёт применитель сам, поэтому судит уже не
// согласие двух копий, а то, доезжает ли объявленное до строк.
type Seed struct {
	// GrantDelegations объявляет делегирование установки; отсутствие и [] не запрашивают записей.
	GrantDelegations []GrantDelegation `yaml:"grantDelegations"`
	// ServiceAccounts — личности самого модуля: под ними он ходит к соседям.
	ServiceAccounts []ServiceAccount `yaml:"serviceAccounts"`
	// Groups — группы модуля для его потребителей. Объявляются пустыми и без
	// прав: что группа получает, сказано в AccessBindings.
	Groups []Group `yaml:"groups"`
	// AccessBindings — выдачи, которыми наделены субъекты этого посева.
	AccessBindings []AccessBinding `yaml:"accessBindings"`
	// Joins — ЧУЖИЕ группы, в которых состоит служебная запись этого модуля.
	// Членство заявляет вступающий, а не перечисляет владелец группы: владелец
	// своих потребителей не знает и знать не должен.
	Joins []Join `yaml:"joins"`
}

// ServiceAccount — служебная запись, заводимая установкой этого модуля.
type ServiceAccount struct {
	Name    string `yaml:"name"`
	Account string `yaml:"account"`
	// Description — под что ИМЕННО эта личность. Поле названо как в продукте
	// (`service_accounts.description`), а не выдуманным синонимом: второе слово
	// для того же предмета разошлось бы с первым.
	Description string `yaml:"description"`
}

// Group — группа, заводимая установкой этого модуля.
type Group struct {
	Name        string `yaml:"name"`
	Account     string `yaml:"account"`
	Description string `yaml:"description"`
}

// AccessBinding — выдача. Имена полей взяты ДОСЛОВНО у контракта
// `CreateAccessBinding`: иначе манифест заводит второй словарь для того же
// предмета, и он разойдётся с первым.
type AccessBinding struct {
	Subjects []Subject `yaml:"subjects"`
	RoleID   string    `yaml:"roleId"`
	// GrantedRelation — ВТОРАЯ форма выдачи: имя отношения модели прав,
	// выдаваемое напрямую на якоре области. Взаимоисключающе с RoleID — ровно
	// одно из двух непусто (задача kacho#1936).
	//
	// Имя взято ДОСЛОВНО у предмета, у которого оно уже есть в двух местах и
	// пишется одинаково: поле чтения публичного контракта
	// `AccessBinding.granted_relation` (в JSON — `grantedRelation`) и колонка
	// `access_bindings.granted_relation`. Третье написание было бы вторым
	// словарём, и он разошёлся бы с первыми молча.
	//
	// Оговорка, без которой это читается как противоречие: у RoleID, ScopeType,
	// ScopeID и Target имя бралось у ЗАПРОСА СОЗДАНИЯ. У формы отношения такого
	// поля нет by construction — контракт объявляет `granted_relation`
	// output-only и говорит прямо, что на вход создания оно не принимается ни в
	// одном запросе. Значит имя берётся у формы ЧТЕНИЯ того же контракта, а не
	// выдумывается: это исполнение правила при отсутствии первого источника, а
	// не послабление.
	GrantedRelation string `yaml:"grantedRelation"`
	ScopeType       string `yaml:"scopeType"`
	ScopeID         string `yaml:"scopeId"`
	Target          string `yaml:"target"`
	// Resources — закрытый перечень объектов, когда Target назван `resources`.
	Resources []TargetResource `yaml:"resources"`
}

// Subject — субъект выдачи. Назван ИМЕНЕМ, а не идентификатором: идентификаторы
// присваивает запись, манифест их знать не может.
type Subject struct {
	Type string `yaml:"type"`
	Name string `yaml:"name"`
}

// TargetResource — один объект закрытого перечня выдачи.
type TargetResource struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
}

// Join — вступление служебной записи модуля в чужую группу.
type Join struct {
	ServiceAccount SubjectRef `yaml:"serviceAccount"`
	Group          SubjectRef `yaml:"group"`
	// Why — зачем вступаем. Членство без причины некому снять: следующий не
	// знает, действует ли ещё основание.
	Why string `yaml:"why"`
}

// SubjectRef — сторона вступления, адресуемая ПАРОЙ (аккаунт, имя): так они
// уникальны в продукте (`groups_account_name_unique`,
// `service_accounts_account_name_unique`). Аккаунты сторон смеют различаться —
// `group_members` связи с аккаунтом не несёт вовсе.
type SubjectRef struct {
	Account string `yaml:"account"`
	Name    string `yaml:"name"`
}

// Load разбирает манифест домена, отвергает всё, что не ложится на объявленную
// форму, и проверяет СВЯЗНОСТЬ разобранного (linkage.go). Возвращаемый манифест
// непуст ТОЛЬКО при nil-ошибке: отвергнутый документ вызывающему не отдаётся ни
// в каком виде, поэтому дальше по пути такой вход не уезжает вовсе.
//
// Порядок проверок — часть контракта, а не деталь: тип ключа судится ДО
// приведения к типизированной цели (иначе предмета уже нет), известный, но не
// описанный раздел — ДО проверки неизвестных полей (иначе автор получил бы
// «неизвестное поле resources» вместо «раздел ещё не описан»), а связность —
// ПОСЛЕ формы и внутри той же загрузки: вынесенная отдельным вызовом, она стала
// бы шагом, который вызывающий вправе забыть, и манифест с выдачей на
// несуществующую роль уехал бы дальше, получив «годен».
func Load(data []byte, opts ...LoadOption) (*Manifest, error) {
	return LoadWithReferent(data, ReferentShippedTable, opts...)
}

// LoadWithReferent — та же загрузка, но referent называет ВЫЗЫВАЮЩИЙ.
//
// Предикат один; разница ровно в том, судит ли загрузчик существование типа
// объекта сам. Почему референтов два и почему это не два места об одном
// предмете — [TypeReferent].
func LoadWithReferent(data []byte, referent TypeReferent, opts ...LoadOption) (*Manifest, error) {
	loadOpts := newLoadOptions(opts)
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShape, err)
	}
	if root.Kind == 0 || len(root.Content) == 0 {
		return nil, ErrEmptyDocument
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: line %d: root node is %s, a manifest is a mapping",
			ErrRootNotMapping, doc.Line, nodeKindName(doc.Kind))
	}

	if faults := checkStringKeys(doc); len(faults) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrNonStringKey, joinFaults(faults))
	}
	if err := refuseUnknownDelegationFields(doc); err != nil {
		return nil, err
	}
	if err := refuseNullDelegations(doc); err != nil {
		return nil, err
	}
	if err := refuseNullSeed(doc); err != nil {
		return nil, err
	}
	// Номер редакции — по УЗЛУ, до строгого разбора: разбор приводит `1.5` к
	// 1 молча, и отказ на нецелое производит только тег (revision.go).
	revision, revisionDeclared, rerr := judgeRevision(doc)
	if rerr != nil {
		return nil, rerr
	}
	if loadOpts.requireRevision && !revisionDeclared {
		return nil, ErrRevisionRequired
	}
	// Ключи `module` и `children` у вложенного правила роли — по сырому узлу,
	// ДО строгого разбора: он отверг бы их общим «неизвестное поле», не назвав
	// причины (kaname#874, rolechildren.go).
	if err := refuseNestedChildKeys(doc); err != nil {
		return nil, err
	}
	// ЗДЕСЬ СТОЯЛ пред-разборный отказ по ключу `verbs` в правиле роли. Он снят
	// ВМЕСТЕ СО СВОИМ ПРЕДМЕТОМ (kacho#1844): поимённая форма права вернулась —
	// вместе с проверкой её полноты по классу, как и предписывал §10 п. 2
	// приёмки `classes-form-of-role-right.md`, снимавшей ключ. Проверка,
	// оставленная без предмета, замолчала бы и была бы неотличима от исправной
	// (§«Снимая ПРЕДМЕТ, разбери проверки по ЗНАКУ утверждения»).
	//
	// Что заняло его место: `validateRuleRightForm` (две записи права рядом не
	// стоят) и `validateRuleNamedVerbs` (названное действие объявлено этим
	// манифестом) — обе ПОСЛЕ разбора, потому что судят разобранное значение, а
	// не сырой узел, и строгость `KnownFields` не трогают.

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShape, err)
	}
	// Второй документ в потоке молча не прочёл бы никто.
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, fmt.Errorf("%w: line %d", ErrMultipleDocuments, extra.Line)
	case errors.Is(err, io.EOF):
	default:
		return nil, fmt.Errorf("%w: %w", ErrShape, err)
	}

	if err := m.validateEnvelope(); err != nil {
		return nil, err
	}

	// Разделы судятся В ПОРЯДКЕ ДОКУМЕНТА, и находки собираются ВСЕ: названная
	// первая заставила бы автора чинить их по одной, по прогону на каждую.
	faults := validateClassGrants(&m, doc)
	faults = append(faults, validateResources(&m, doc, referent)...)
	faults = append(faults, validateChildRegistration(&m, doc)...)
	faults = append(faults, validateContainerVerbs(&m, doc, loadOpts.oracle)...)
	faults = append(faults, ValidateGrantVerbs(&m)...)
	faults = append(faults, validateRoles(&m, doc, moduleSetFor(&m, loadOpts.modules))...)
	faults = append(faults, validateDeprecatedVerbs(&m, doc)...)
	faults = append(faults, refuseObjectRefs(&m, doc)...) // ссылки на объекты, kaname#965

	// Связность — последняя ступень той же загрузки; почему не отдельным
	// вызовом, сказано в шапке Load. Перечень ролей приезжает ИЗ РАЗОБРАННОГО
	// ДОКУМЕНТА: послабление kacho#1088, при котором он подавался параметром, истекло
	// вместе с описанием раздела.
	// Объявленность раздела доезжает до применителя ЗНАЧЕНИЕМ и берётся ОТ ТОГО
	// ЖЕ различителя, что судит связность. Второго решателя здесь не заводится:
	// разойдясь, он дал бы применителю и проверке разные ответы об одном
	// документе — и разошёлся бы молча, потому что на обычном манифесте оба
	// отвечают одинаково.
	declaredRoles := roleIDsOf(doc, &m)
	m.rolesDeclared = declaredRoles.declared
	census, linkFaults := validateSeedLinkage(&m, doc, declaredRoles, loadOpts.oracle)
	faults = append(faults, linkFaults...)
	if len(faults) > 0 {
		return nil, errors.Join(faults...)
	}
	m.linkage = census
	linkPublicRead(&m)
	m.revision, m.revisionDeclared = revision, revisionDeclared
	// Отпечаток — над ТЕМ ЖЕ деревом узлов и только для принятого документа:
	// отвергнутый наружу не отдаётся вовсе, и считать его отпечаток незачем.
	digest, derr := digestOfNode(doc)
	if derr != nil {
		return nil, fmt.Errorf("%w: %w", ErrShape, derr)
	}
	m.digest = digest
	return &m, nil
}

// roleIDsOf — роли, объявленные РАЗОБРАННЫМ документом.
//
// Состояний ТРИ, а не два, и различает их присутствие самого ключа в документе:
// «раздел не объявлен» значит «сверять не с чем», «объявлен и пуст» — «автор
// сказал, что ролей у него нет», и всякая выдача тогда ссылается в пустоту.
// Схлопни их в одно — и правило замолчит ровно там, где автор ошибся.
func roleIDsOf(doc *yaml.Node, m *Manifest) roleIDs {
	if mapValue(doc, "roles") == nil {
		return rolesNotDeclared()
	}
	ids := make([]string, 0, len(m.Roles))
	for _, r := range m.Roles {
		ids = append(ids, r.ID)
	}
	return rolesDeclared(ids...)
}

// validateEnvelope — оболочка: по какой версии читать и чей это манифест.
func (m *Manifest) validateEnvelope() error {
	switch {
	case m.APIVersion == "":
		return fmt.Errorf("%w: supported: %s", ErrAPIVersionRequired, strings.Join(supportedAPIVersions, ", "))
	case !contains(supportedAPIVersions, m.APIVersion):
		return fmt.Errorf("%w: got %q, supported: %s",
			ErrUnsupportedAPIVersion, m.APIVersion, strings.Join(supportedAPIVersions, ", "))
	}

	// Имя модуля судится ФОРМОЙ, а не членством в перечне, порождённом сборкой
	// (задача размыкания набора). Прежде здесь стоял `authzmap.CatalogSeedModules()`
	// — таблица, которую из НАШИХ ЖЕ манифестов и порождают, — и оператор чужого
	// облака не мог объявить свой модуль НИ ПРИ КАКОМ входе: круг замыкался ровно
	// так же, как замыкался он у таблицы типов (см. [TypeReferent]).
	//
	// Отказ при этом не исчез, он сменил ПРИЧИНУ: негодная форма имени
	// ([ErrMalformedModule]) и имя, объявленное дважды одним обходом
	// ([ErrModuleCollision], судится обходом — здесь одного документа мало).
	// Обе причины автор манифеста читает и обе может исправить, тогда как канон
	// образа ему недоступен вовсе.
	//
	// Членство модулей, названных ПРАВИЛАМИ ролей, судится отдельно и другим
	// набором — собственным объявлением документа плюс внесённым вызывающим
	// (moduleset.go): это вопрос «есть ли такой модуль у установки», а здесь
	// вопрос «как называется этот».
	if m.Module == "" {
		return fmt.Errorf("%w: имя модуля обязательно, форма %s",
			ErrModuleRequired, domain.ModuleNameGrammar())
	}
	if !domain.IsWellFormedModuleName(m.Module) {
		return fmt.Errorf("%w: got %q, форма имени модуля — %s: строчные латинские "+
			"буквы, цифры и дефис, первый знак — буква",
			ErrMalformedModule, m.Module, domain.ModuleNameGrammar())
	}
	return nil
}

// refuseNullSeed — `seed:` без значения. Отличить «ключа нет» от «ключ есть и
// пуст» по разобранному указателю уже нельзя: YAML даёт null, указатель — nil.
func refuseNullSeed(doc *yaml.Node) error {
	for i := 0; i+1 < len(doc.Content); i += 2 {
		key, value := doc.Content[i], doc.Content[i+1]
		if key.Value != "seed" || value.Tag != "!!null" {
			continue
		}
		return fmt.Errorf(
			"%w: line %d: write `seed: {}` to declare an empty seed, or omit the key entirely",
			ErrSeedDeclaredNull, key.Line)
	}
	return nil
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func nodeKindName(k yaml.Kind) string {
	switch k {
	case yaml.DocumentNode:
		return "a document"
	case yaml.SequenceNode:
		return "a sequence"
	case yaml.MappingNode:
		return "a mapping"
	case yaml.ScalarNode:
		return "a scalar"
	case yaml.AliasNode:
		return "an alias"
	default:
		return "of an unknown kind"
	}
}
