// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// check_value_lanes.go — перепись проверок схемы по вопросу «чьё это значение»
// (kaname#395): дом решения, какой отказ 23514 есть ввод вызывающего, а какой —
// дефект службы.
//
// # Зачем
//
// Колонку, которую пишет служба, вызывающий не присылает. Отказ проверки на ней
// значит «служба записала то, чего её собственная схема не допускает», и ответ
// `INVALID_ARGUMENT` обвинял бы вызывающего в ошибке, которую ему нечем
// исправить, а оператору не оставлял бы ни строки в журнале. Такой отказ
// отвечает фиксированным `INTERNAL` с записью о сработавшем рубеже; отказ по
// значению, которое прислал вызывающий, остаётся полосой ввода с текстом
// `checkText`.
//
// # Правило решения
//
// Проверка — полоса ВВОДА, если её предикат читает значение, которое прислал
// вызывающий (как есть, после обрезки пробелов либо арифметикой от присланного
// числа — срок от присланного ttl), и отказ может вызвать это значение, пока
// колонки службы держат то, что служба пишет на пути вызывающего. Иначе —
// полоса ДЕФЕКТА СЛУЖБЫ: значение чеканит, штампует, выводит, раскладывает,
// сериализует служба либо берёт его из своего закрытого словаря (в том числе
// переводом перечисления контракта в слово).
//
// Вызывающий — всякий, кто присылает значение запросом: арендатор, соседняя
// служба (регистрация ресурса, публикация чтения), модуль своим манифестом
// (`InternalModuleService.Apply`), поставщик личности своим вебхуком, оператор
// командой владельца БД. Посадка при старте вызывающим не считается: её
// величины судит страж старта.
//
// # Форма переписи
//
// Ключ — таблица так, как её называет сервер в отказе. Таблица без перечней
// (`nil`) пишется службой целиком: ВСЯКАЯ её проверка, в том числе заведённая
// позже миграцией, судит значение службы — ввода, который она могла бы судить,
// в такой таблице нет. У таблицы, куда попадает присланное, КАЖДАЯ проверка
// названа своей полосой: новая проверка такой таблицы решения не получает, пока
// его не примут, и проба переписи на живой схеме
// (`TestIntegration_CheckLedgerCoversTheLiveSchema`) называет её. Нерешённый
// отказ, как и отказ таблицы вне переписи, отвечает прежней полосой ввода.
//
// Решения, принятые раньше этой переписи, в ней сохранены, а не пересмотрены:
// форму имени и имени роли служба судит сама (kacho#718, kacho#1279, kacho#1903) — эти
// проверки отводятся в полосу дефекта своими ветвями до общей; проекция
// «роль → тип × глагол» отдаёт отказ пустой пары вызывающему (`ReplaceRoleVerbs`,
// `TestIAMRV109_EmptyPairIsRefusedAndNothingIsWritten`); полосу дефекта
// таблицы клиентов называет перечень #317 (`interactiveClientProducedValueChecks`).
//
// # Чего здесь нет
//
// Таблица секрета способа входа по имени здесь не называется: её называет только
// её адаптер (гейт `internal/check` о материале способа входа), и решение о ней
// приходит предикатом `isLoginMethodsTable` — все её проверки судят значения
// службы.
//
// Отказ 23514, поднятый триггером БЕЗ клаузы `CONSTRAINT` (вид участника группы,
// вид субъекта выдачи, ярус потолка, адреса возврата клиента), имени не несёт и
// разбору по нему не поддаётся; каждый такой триггер судит присланное и отвечает
// полосой ввода общим текстом. Отказ триггера С клаузой
// (`role_rule_selectors_types_live`) в переписи есть — рядом со своей таблицей.

import (
	"maps"
	"slices"
)

// checkTableLanes — решение переписи о таблице, куда попадает присланное:
// каждая её проверка в одном из двух перечней.
type checkTableLanes struct {
	// caller — проверки, судящие значение, которое прислал вызывающий.
	caller []string
	// service — проверки, судящие значение, которое производит служба.
	service []string
}

// checkValueLanes — перепись проверок схемы. Основание — рядом с каждой
// таблицей.
var checkValueLanes = map[string]*checkTableLanes{
	// Поколение, владелец и срок аренды назначаются обработчиками в PostgreSQL.
	"binding_reconcile_work":        nil,
	"binding_reconcile_census":      nil,
	"binding_reconcile_completion":  nil,
	"binding_reconcile_observation": nil,
	"binding_expiry_attempt":        nil,
	"resource_reconcile_attempt":    nil,
	// Оси, ключ окна, хеши, остаток и набор времён формирует сама служба.
	"authority_oauth_quota_key": nil,
	"oauth_quota_failed_proofs": nil,
	"oauth_quota_pace":          nil,
	// Только исполнитель назначает вид области, поколение и число отказов.
	"orphan_scope_work": nil,
	// Версию протокола и принадлежность попытки задаёт БД.
	"delivery_protocol":    nil,
	"invite_mail_delivery": nil,
	// AddAccessLabelValues принимает ключ и область от владельца. Начальную
	// редакцию ставит DEFAULT, следующие вычисляет триггер значений.
	"authority_access_label_definition": {
		caller: []string{
			"authority_access_label_definition_label_key_check",
			"authority_access_label_scope",
		},
		service: []string{"authority_access_label_definition_revision_check"},
	},
	// Очередь пересчёта выводится из подтверждённых фактов и снимка корня.
	"authority_access_label_dirty_fact": nil,
	"authority_access_label_dirty_root": nil,
	// Перечень допустимых значений присылает владелец в AddAccessLabelValues.
	"authority_access_label_value": {caller: []string{"authority_access_label_value_label_value_check"}},
	// Ревизии, время и хеш ключа повтора записывает механизм приостановки.
	"authority_account_access_state":    nil,
	"authority_account_access_commands": nil,
	// Единственную строку создаёт миграция, ревизию повышает триггер восстановления.
	"authority_account_page_visibility": nil,
	// Служба установки связывает LOGIN ролей исполнения и пишет их профили.
	"authority_account_create_executor": nil,
	"authority_group_create_executor":   nil,
	"authority_project_create_executor": nil,
	"authority_sa_create_executor":      nil,
	// kaname#1034: закрытое поколение DB snapshot; caller его не присылает.
	"authority_binding_epoch": nil,
	// Служба резервирует запись журнала для удаления выдачи установленного типа.
	"authority_binding_generation_deletion": nil,
	// Закрытую квитанцию создаёт owner-программа после допуска: координата
	// связана с точным образом регистрации, версия и время выбраны PostgreSQL,
	// пользователь взят из подтверждённой личности.
	"authority_child_creation": {
		service: []string{
			"authority_child_creation_child_id_check",
			"authority_child_creation_child_type_check",
			"authority_child_creation_created_at_check",
			"authority_child_creation_source_version_check",
			"authority_child_creation_user_id_check",
		},
	},
	// Состояние инкарнации родителя выводится из удержанного зеркала.
	// closed_at устанавливает закрытая программа на времени решения PostgreSQL.
	"authority_child_parent_state": {
		service: []string{
			"authority_child_parent_state_closed_at_check",
			"authority_child_parent_state_object_id_check",
			"authority_child_parent_state_object_type_check",
		},
	},
	// kaname#1034: закрытую строку команды Forward пишет служба; число эффектов
	// вычисляет cardinality(payloads), вызывающий его и поля anchor не задаёт.
	"authority_forward_emit_anchor_v4": nil,
	// Владелец задаёт аккаунт и ожидаемую редакцию. Получателя разрешает запрос
	// к аккаунту, идентификаторы выдачи генерирует служба, время ставит БД.
	"authority_initial_access_label_apply_issuance": {
		caller: []string{
			"authority_initial_access_label_apply__definition_revision_check",
			"authority_initial_access_label_apply_issuance_account_id_check",
		},
		service: []string{
			"authority_initial_access_label_apply_is_recipient_user_id_check",
			"authority_initial_access_label_apply_issuance_binding_id_check",
			"authority_initial_access_label_apply_issuance_issued_at_check",
			"authority_initial_access_label_apply_issuance_role_id_check",
		},
	},
	// В кластерной команде аккаунт и проект заполняет программа, а длину
	// идентификатора получателя определяет значение, присланное владельцем.
	"authority_initial_apply_command": {caller: []string{"authority_initial_apply_cluster_target"}},
	// Владелец задаёт получателя и ожидаемую редакцию. Идентификаторы выдачи
	// генерирует служба, время ставит БД.
	"authority_initial_cluster_apply_issuance": {
		caller: []string{
			"authority_initial_cluster_apply_issua_definition_revision_check",
			"authority_initial_cluster_apply_issuanc_recipient_user_id_check",
		},
		service: []string{
			"authority_initial_cluster_apply_issuance_binding_id_check",
			"authority_initial_cluster_apply_issuance_issued_at_check",
			"authority_initial_cluster_apply_issuance_role_id_check",
		},
	},
	// Координаты приглашения проверяются до записи, а закрытый билет и
	// сохранённое происхождение формирует программа БД.
	"authority_invite_service_origin":        nil,
	"authority_invite_service_origin_ticket": nil,
	// Удостоверение истории создаёт программа БД при начальной установке.
	"authority_iori_registration_history": nil,
	// Триггер берёт уже проверенные координаты из зеркала и вычисляет отсечку
	// снятия. Точность версии определяется значением из RegisterResource.
	"authority_iori_registration_lifecycle": {
		caller: []string{"authority_iori_registration_lifecycle_source_version_check"},
		service: []string{
			"authority_iori_registration_lifecycle_account_id_check",
			"authority_iori_registration_lifecycle_check",
			"authority_iori_registration_lifecycle_object_id_check",
			"authority_iori_registration_lifecycle_object_type_check",
			"authority_iori_registration_lifecycle_project_id_check",
		},
	},
	// stage-module-seed читает модуль, редакцию и поля действий из доставленного
	// манифеста. Проверка действий судит и присланные строки, например описание.
	// Источник документа и контракт выбирает команда из закрытых вариантов,
	// отпечатки вычисляют загрузчик и компилятор. Команда читает идентичность
	// и публикацию, а BEFORE INSERT строит свидетелей и очищает временные поля.
	"authority_module_seed_approval": {
		caller: []string{
			"authority_module_seed_approval_actions_check",
			"authority_module_seed_approval_document_revision_check",
			"authority_module_seed_approval_module_check",
		},
		service: []string{
			"authority_module_seed_approval_action_wire_check",
			"authority_module_seed_approval_catalog_id_check",
			"authority_module_seed_approval_catalog_witness",
			"authority_module_seed_approval_declared_role_sources_check",
			"authority_module_seed_approval_document_digest_check",
			"authority_module_seed_approval_effect_digest_check",
			"authority_module_seed_approval_model_id_check",
			"authority_module_seed_approval_projector_version_check",
			"authority_module_seed_approval_publication",
			"authority_module_seed_approval_raw_digest_check",
			"authority_module_seed_approval_role_witness_check",
			"authority_module_seed_approval_selection_check",
			"authority_module_seed_approval_writer_contract_check",
		},
	},
	// Одноразовый билет пишет программа входа: субъект уже аутентифицирован,
	// ветвь и пара LOGIN определены, материал сгенерирован и транзакцию привязывает БД.
	"authority_personal_bootstrap_ticket": nil,
	// kaname#1034: поколения источников и отложенная очередь их обновления
	// принадлежат службе; runtime не может прислать или изменить эти значения.
	"authority_policy_epoch": nil,
	// Квитанция снятия строится из удержанного зеркала и подтверждённой отсечки.
	"authority_resource_withdrawal_custody": nil,
	// Проекция роли на определение доступа хранит отпечаток компилятора.
	"authority_role_access_label_rule": {service: []string{"authority_role_access_label_rule_fp"}},
	// Пары LOGIN и признаки установки пишет программа установки ролей.
	"authority_role_actor_login":       nil,
	"authority_role_gen1_installation": nil,
	"authority_sa_key_bootstrap_pin":   nil,
	// Выведенные строки материализации выдачи — служба раскладывает принятую
	// выдачу в кортежи.
	"access_binding_emitted_tuples": nil,
	// Множество субъектов выдачи: идентификатор и слово вида прислал вызывающий.
	"access_binding_subjects": {caller: []string{
		"access_binding_subjects_id_nonempty_ck",
		"access_binding_subjects_type_ck",
	}},
	// Члены цели выдачи — материализация по правилу и зеркалу, пишет служба.
	"access_binding_target_members": nil,
	// Выдача: субъект, роль, область, цель, срок и метки прислал вызывающий.
	// Выдавшего и отозвавшего называет служба по проверенному принципалу;
	// состояние, отзыв, ярус и форму отношения системной выдачи ставит служба —
	// на пути вызывающего отношение пусто, и его проверки молчат. Форму цели
	// (`access_bindings_target_form_ck`, kaname#863) сериализует служба
	// (`relverdict.EncodeTarget`) из уже разобранного запроса: вызывающий шлёт
	// поля контракта, а не JSON колонки, и формы вне контракта ему прислать
	// нечем — её отказ есть дефект писателя. Число элементов перечня
	// (`access_bindings_target_resources_card_ck`) — длина присланного списка,
	// и оно остаётся полосой ввода.
	"access_bindings": {
		caller: []string{
			"access_labels_valid",
			"access_bindings_expires_future_ck",
			"access_bindings_grant_form_ck",
			"access_bindings_labels_valid",
			"access_bindings_resource_ck",
			"access_bindings_subject_ck",
			"access_bindings_target_resources_card_ck",
			"access_bindings_wildcard_subject_is_system_ck",
		},
		service: []string{
			// Версию управляющего источника выбирает служба после проверки выдачи.
			"access_bindings_grant_capability_version_check",
			"access_bindings_granted_by_check",
			"access_bindings_granted_relation_shape_ck",
			"access_bindings_relation_form_anchor_ck",
			"access_bindings_relation_form_is_system_ck",
			// Причину отзыва ставит служба из своего закрытого словаря (kaname#963).
			"access_bindings_revocation_reason_ck",
			"access_bindings_revoked_by_check",
			"access_bindings_revoked_consistency_ck",
			"access_bindings_scope_ck",
			"access_bindings_status_ck",
			"access_bindings_target_form_ck",
		},
	},
	// Вызов ключа доступа — вызов, назначение и срок чеканит служба.
	"access_key_challenges": nil,
	// Испытание полосы входа ключом (Ф13, kaname#613): контекст формы приходит
	// печеньем `kaname_form` КАК ЕСТЬ — это значение вызывающего, и его длину
	// судит ввод: первым — отказ формы глагола `begin` до записи, вторым —
	// самопроверка `AccessKeyLoginChallenge.Validate` в адаптере. Проверка
	// схемы — последний рубеж того же ввода: разойдись с ней самопроверка, до
	// базы дошло бы присланное значение, и отказ остаётся полосой ввода, как у
	// всякого присланного поля, которое судит и домен. Испытание чеканит
	// служба, оба момента и предел ставит база от срока контракта, отметку
	// потребления — оператор отбора.
	"access_key_login_challenges": {
		caller: []string{"access_key_login_challenges_form_context_check"},
		service: []string{
			"access_key_login_challenges_challenge_check",
			"access_key_login_challenges_consumed_check",
			"access_key_login_challenges_span_check",
		},
	},
	// Испытание повышения ключом доступа (kaname#827, замысел §2.1 п. 7):
	// значение чеканит служба, запись сессии называет `resolveLiveSession`,
	// моменты ставят часы службы — ввода вызывающего в строке нет, и всякая
	// проверка таблицы судит значение службы.
	"access_key_step_up_challenges": nil,
	// Запись выпуска токена доступа: идентификатор выпуска и оба момента чеканит
	// подписант, семейство называет церемония (`RecordAccessToken`, «ИСХОДОВ
	// ДВА»). Эта строка — единственный дом решения о полосе отказа таблицы:
	// писатель выпуска (`issuanceRefusal`) спрашивает её и распространяет на
	// весь класс отказа целостности, своего суждения не держит.
	issuanceTable: nil,
	// Проекция посадки, записанная при старте; её величины судит страж старта.
	"account_admission_rate_limits": nil,
	// Строки живых аккаунтов после свёртки (kaname#1052, Р6а) ведёт только
	// триггер на аккаунтах: свёрнутую строку, держателя-аккаунт и счёт имён он
	// выводит сам из уже принятой строки аккаунта. Проверка держателя
	// (`account_handles_holder_check`) судит согласованность, которую
	// производит триггер, — её отказ есть дефект службы. Занятость строки
	// чужим аккаунтом — отказ уникальности (23505), а не проверки.
	"authority_account_handles": nil,
	// Описание и метки прислал вызывающий; форму имени служба судит сама (kacho#718).
	// Правило «имя формы идентификатора — только своё» судит пару, которую
	// прислал вызывающий (имя и, у администратора облака, идентификатор), и
	// отвечает тем же текстом, что тип (kaname#549, Р6).
	"accounts": {
		caller: []string{
			"access_labels_valid",
			"accounts_description_check", "accounts_labels_valid",
			"accounts_name_is_not_a_foreign_id",
		},
		service: []string{"accounts_name_check"},
	},
	// Журнал аудита и раздельные квитанции внешних SIEM-приёмников — пишет служба.
	"audit_outbox":                 nil,
	"audit_outbox_sink_deliveries": nil,
	"workload_siem_budget":         nil,
	// Сохранённый bundle, его фаза и режим записи выводятся службой из принятой
	// модели и каталога. Их контрольные значения не являются полями запроса.
	"authority_bundle_handoff":         nil,
	"authority_publication_activation": nil,
	"authority_semantic_identity":      nil,
	"authority_writer_protocol":        nil,
	// Owner-managed ACL recovery metadata and the fixed writer generation are
	// produced by migrations/lifecycle, never supplied by a public caller.
	"authority_producer_acl_restore_v2": nil,
	"authority_writer_contract":         nil,
	// Код авторизации: вызов PKCE, его способ и адрес возврата прислал клиент;
	// дайджест, сроки и погашение — служба.
	"authorization_codes": {
		caller: []string{
			"authorization_codes_challenge_form_ck",
			"authorization_codes_challenge_method_ck",
			"authorization_codes_redirect_uri_ck",
		},
		service: []string{
			"authorization_codes_deactivated_pair_ck",
			"authorization_codes_deactivated_reason_ck",
			"authorization_codes_digest_form_ck",
			"authorization_codes_expiry_after_issue_ck",
		},
	},
	// Каталог модуля: имя модуля — из манифеста; живость и снятие — служба.
	// Номер применённой редакции — из манифеста как есть (ключ `revision`,
	// kaname#865); отпечаток содержимого считает служба над деревом узлов
	// документа, и пару из номера и отпечатка пишет оператор
	// сравнения-и-записи службы.
	"catalog_module": {
		caller: []string{
			"catalog_module_applied_revision_positive",
			"catalog_module_nonempty",
			"catalog_module_undotted",
		},
		service: []string{
			"catalog_module_applied_digest_form",
			"catalog_module_applied_pair",
			"catalog_module_live_matches_retired",
		},
	},
	// Манифест задаёт модуль, ресурс, тип модели, типы и имена указателей,
	// записи сверх указателя (kaname#982) и политику регистрации потомка (kaname#1045).
	// Служба формирует точечное имя и устанавливает живость, снятие и преемника.
	"catalog_resource": {
		caller: []string{
			"catalog_resource_child_registration_form",
			"catalog_resource_module_undotted",
			"catalog_resource_nonempty",
			"catalog_resource_object_type_form",
			"catalog_resource_parent_names_form",
			"catalog_resource_parent_types_form",
			"catalog_resource_resource_undotted",
			"catalog_resource_writes_form",
		},
		service: []string{
			"catalog_resource_dotted_form",
			"catalog_resource_live_matches_retired",
			"catalog_resource_successor_only_when_retired",
		},
	},
	// Каталог глагола: глагол — из манифеста; каноническую форму наводит служба
	// (`modulecatalog.canonicalVerb`), живость — служба. Контейнерное действие
	// (kaname#1003): родитель и отношение — из `containerVerbs` манифеста, а ярусность
	// строки (`per_object`) выводит служба.
	"catalog_verb": {
		caller: []string{
			"catalog_verb_container_pair_ck",
			"catalog_verb_container_relation_form_ck",
			"catalog_verb_nonempty",
			"catalog_verb_undotted",
		},
		service: []string{
			"catalog_verb_canonical",
			"catalog_verb_container_is_tier_ck",
			"catalog_verb_live_matches_retired",
		},
	},
	// Повтор утверждения клиента: идентификаторы утверждения и клиента — из
	// утверждения, которое предъявил вызывающий.
	"client_assertion_replay": {caller: []string{
		"client_assertion_replay_assertion_ck",
		"client_assertion_replay_client_ck",
	}},
	// Выдача администратора кластера: идентификатор субъекта прислал
	// вызывающий; слово вида служба переводит из перечисления контракта,
	// идентификатор, выдавшего и срок ставит служба.
	"cluster_admin_grants": {
		caller: []string{"cluster_admin_grants_subject_id_check"},
		service: []string{
			"cluster_admin_grants_granted_by_check",
			"cluster_admin_grants_id_check",
			"cluster_admin_grants_subject_type_check",
			"cluster_admin_grants_until_check",
		},
	},
	// Корневой кластер заводится схемой; писателя у службы нет.
	"clusters": nil,
	// Отложенная смена адреса (kaname#635): идентификатор, дайджест, сроки и
	// счёт попыток чеканит служба; новый адрес прислал вызывающий, но в строку
	// он ложится уже приведённым и проверенным формой глагола (`judgeNewEmail`)
	// — отказ ограничения на нём дефект службы, а не ввод.
	"email_change_codes": nil,
	// Код подтверждения адреса (kaname#456): идентификатор, дайджест, адрес
	// строки человека, сроки и счёт попыток чеканит служба.
	"email_verification_codes": nil,
	// Доверенный издатель: издатель, субъект, ключ и его алгоритм прислал
	// вызывающий; срок — арифметикой от присланного ttl.
	"federated_trusted_issuers": {caller: []string{
		"federated_trusted_issuers_alg_ck",
		"federated_trusted_issuers_expires_future_ck",
		"federated_trusted_issuers_issuer_ck",
		"federated_trusted_issuers_key_not_blank",
		"federated_trusted_issuers_subject_ck",
	}},
	// Очередь кортежей модели прав — пишет служба.
	"fga_outbox": nil,
	// Делегирование права выдавать (kaname#986): оси проверены формой запроса до
	// записи (размер, повторы, типы субъекта), модуль, состояние, ссылку на учётку
	// и принципалов шагов служба выводит сама — отказ проверки здесь дефект службы.
	"grant_delegations": nil,
	// Участник группы: слово вида прислал вызывающий.
	"group_members": {caller: []string{"group_members_type_check"}},
	// Описание и метки прислал вызывающий; форму имени служба судит сама (kacho#718).
	"groups": {
		caller:  []string{"access_labels_valid", "groups_description_check", "groups_labels_valid"},
		service: []string{"groups_name_check"},
	},
	// Сессия человека: дайджест предъявителя, способы, уровень, сроки и причину
	// завершения пишет служба; причина — константа домена.
	"human_sessions": nil,
	// Окно допуска личностей — счётчик службы.
	"identity_admission_windows": nil,
	// Журнал личностей пишет триггер схемы.
	"identity_journal": nil,
	// Реестр выданных идентификаторов аккаунта пополняет только триггер на
	// вставку аккаунта значениями всей формы аккаунта — чеканенными и заданными
	// клиентом (kaname#549, kaname#1052, Р5).
	"issued_account_ids": nil,
	// Клиент: перечни адресов возврата прислал вызывающий; идентификатор,
	// состояние, способ и материал секрета — служба и производитель клиента
	// (перечень #317), форму имени служба судит сама (kacho#718).
	interactiveClientsTable: {
		caller: []string{
			"interactive_clients_post_logout_uris_count_ck",
			"interactive_clients_redirect_uris_count_ck",
		},
		service: append(slices.Sorted(maps.Keys(interactiveClientProducedValueChecks)),
			"interactive_clients_name_check"),
	},
	// Очередь писем — событие и адресата пишет служба.
	"invite_mail_outbox": nil,
	// Окно писем: адресата приводит к канонической форме служба.
	"invite_mail_windows": nil,
	// Неудачный вход: ключ — присланный адрес (писатель сам отвечает на пустой
	// полосой ввода); область — словарь службы.
	"login_failures": {
		caller:  []string{"login_failures_key_check"},
		service: []string{"login_failures_scope_check"},
	},
	// Членство — идентификатор и состояние чеканит служба.
	"memberships": nil,
	// Отсечка выпущенных токенов: субъект и причину прислал вызывающий;
	// решившего называет служба по проверенному принципалу.
	"minted_token_revocations": {
		caller:  []string{"minted_token_revocations_reason_ck", "minted_token_revocations_subject_ck"},
		service: []string{"minted_token_revocations_decider_ck"},
	},
	// Размер исходного документа и номер редакции приходят из декларации.
	// Отпечаток канонического документа вычисляет загрузчик.
	"module_part_revision": {
		caller:  []string{"module_part_revision_document_size", "module_part_revision_positive"},
		service: []string{"module_part_revision_digest_form"},
	},
	// Привязка объекта к проекту (kaname#983): id объекта и проект пришли
	// регистрацией вызывающего (строкой зеркала), модельное имя типа выводит
	// служба из строки каталога.
	"object_project_binding": {
		caller: []string{"object_project_binding_object_id_nonempty", "object_project_binding_project_id_nonempty"},
		service: []string{
			"object_project_binding_object_type_model_dictionary",
			"object_project_binding_object_type_nonempty",
		},
	},
	// Операция — вид принципала ставит служба.
	"operations": nil,
	// Only Kaname issues a binding to the principal and resource generation.
	// A constraint violation is a service invariant failure, not a bad field.
	"operation_admissions": nil,
	// При резервировании служба сама выбирает одноразовое значение
	// и записывает его дайджест фиксированной длины.
	"operation_user_reservations": nil,
	// Проекция посадки, записанная при старте; её величины судит страж старта.
	"own_ceilings": nil,
	// Выпуск, владельца, проверенного клиента и оба срока фиксирует служба.
	"personal_token_issuances": nil,
	// Учёт числа ресурсов ведут схема и служба.
	"project_resource_quotas": nil,
	// Описание и метки прислал вызывающий; форму имени служба судит сама (kacho#718).
	"projects": {
		caller:  []string{"access_labels_valid", "projects_description_check", "projects_labels_valid"},
		service: []string{"projects_name_check"},
	},
	// Очередь компенсаций поставщика — пишет служба.
	"provider_compensation_outbox": nil,
	// Публикация чтения: тип и идентификатор объекта прислал его владелец.
	// Receipt составляет адаптер из фактически принятого источника; формат,
	// версия, область и связь с bundle принадлежат служебной проекции.
	"producer_source_receipt": nil,
	// Номер, собранный текст и отпечатки модели и каталога производит публикация.
	"publication_model_revision": nil,
	"public_read_publication": {caller: []string{
		"public_read_publication_object_id_nonempty",
		"public_read_publication_object_type_model_dictionary",
	}},
	// Код восстановления — идентификатор, дайджест и сроки чеканит служба.
	"recovery_codes":    nil,
	"recovery_dispatch": nil,
	// Завершение восстановления: внешний субъект и идентификатор токена приходят
	// вызывающим внутреннего глагола (прежде — вебхук поставщика личности, снят
	// с ним, kaname#363); человека и счёт сессий определяет служба.
	"recovery_completions": {
		caller:  []string{"recovery_completions_external_id_check", "recovery_completions_jti_check"},
		service: []string{"recovery_completions_count_check", "recovery_completions_user_id_check"},
	},
	// Токен обновления — дайджесты, сроки, поколение и ротацию ведёт служба.
	"refresh_tokens": nil,
	// Происхождение наката записывает только миграция: версия формата, флаги
	// исходных линий и состояние не поступают от вызывающего (kaname#1096).
	// Назначения установки, переключатель снятия и захваченная прежняя личность
	// производятся службой/миграцией, никогда не полями запроса регистрации.
	"registration_account_writer_assignment":      nil,
	"registration_account_writer_switch":          nil,
	"registration_legacy_cluster_writer_identity": nil,
	"registration_lineage_origin":                 nil,
	// Факт отношения выводит триггер схемы из очереди кортежей.
	"relation_fact":         nil,
	"relation_fact_removal": nil,
	// Журнал ресурсов — событие пишет служба.
	"resource_journal": nil,
	// Зеркало чужого ресурса: тип, идентификатор и метки доступа прислала
	// служба-владелец. Форму объекта обычных меток задаёт сериализатор службы.
	"resource_mirror": {
		caller: []string{
			"access_labels_valid",
			"resource_mirror_access_label_authoring_only",
			"resource_mirror_id_nonempty",
			"resource_mirror_type_nonempty",
		},
		service: []string{"resource_mirror_labels_object"},
	},
	// Цепь предков: идентификаторы объекта и родителя прислал владелец; типы
	// переводит в словарь модели и глубину считает служба.
	"resource_parent_edge": {
		caller: []string{
			"resource_parent_edge_no_self",
			"resource_parent_edge_object_id_nonempty",
			"resource_parent_edge_parent_id_nonempty",
		},
		service: []string{
			"resource_parent_edge_depth_bounded",
			"resource_parent_edge_object_type_model_dictionary",
			"resource_parent_edge_object_type_nonempty",
			"resource_parent_edge_parent_type_model_dictionary",
			"resource_parent_edge_parent_type_nonempty",
		},
	},
	// Очередь сверки зеркала — пишет служба.
	"resource_reconcile_outbox": nil,
	// Историю допущенных указателей и квитанции снятия производит служба после
	// допуска регистрации; вызывающий не пишет строки истории напрямую.
	"resource_registration_pointer":    nil,
	"resource_registration_retirement": nil,
	// Отпечаток исходного правила вычисляет служба; вызывающий его не присылает.
	// Будущие проверки остальных полей требуют самостоятельного решения.
	"role_bind_role_rule": {
		service: []string{"role_bind_role_rule_fp_check"},
	},
	"role_create_binding_rule": {
		service: []string{"role_create_binding_rule_fp_check"},
	},
	// Сирота выдачи — следствие снятия, пишет служба.
	"role_grant_orphan": nil,
	// Ссылки правил роли: модуль, ресурс и глагол — из присланного правила;
	// живость — служба.
	"role_rule_ref": {
		caller: []string{
			"role_rule_ref_module_undotted",
			"role_rule_ref_nonempty",
			"role_rule_ref_resource_undotted",
			"role_rule_ref_verb_nonempty",
			"role_rule_ref_verb_undotted",
		},
		service: []string{"role_rule_ref_live_true"},
	},
	// Селекторы правил роли: метки, имена и типы — из присланного правила;
	// рукав, отпечаток, форму объекта меток и живость ставит служба. Живость
	// присланного типа судит триггер, поднимающий отказ по имени
	// `role_rule_selectors_types_live`: таблицы он сегодня не называет, но
	// назвавший её отказ обязан остаться вводом.
	//
	// Контейнер вложенного селектора (kaname#874) делится так же: тип, ветвь,
	// имена и метки контейнера — из присланного правила-владельца (манифест
	// модуля), форму объекта его меток ставит служба.
	"role_rule_selectors": {
		caller: []string{
			"role_rule_selectors_access_labels_valid",
			"role_rule_selectors_arm_shape",
			"role_rule_selectors_container_access_labels_valid",
			"role_rule_selectors_container_labels_valid",
			"role_rule_selectors_container_not_own_type",
			"role_rule_selectors_container_shape",
			"role_rule_selectors_creator_is_top_anchor_ck",
			"role_rule_selectors_labels_valid",
			"role_rule_selectors_types_live",
			"role_rule_selectors_types_nonempty",
		},
		service: []string{
			"role_rule_selectors_arm_valid",
			"role_rule_selectors_container_labels_obj",
			"role_rule_selectors_fp_nonempty",
			"role_rule_selectors_labels_obj",
			"role_rule_selectors_live_true",
			// Карту глаголов правила вычисляет служба из каталога (kaname#878).
			"role_rule_selectors_verbs_valid",
		},
	},
	// Сокращение селектора — следствие снятия каталога, пишет служба.
	"role_selector_prune": nil,
	// Проекция «роль → тип × глагол»: пара из присланных разрешений, отказ пустой
	// пары — ввод (`ReplaceRoleVerbs`); живость — служба.
	"role_verb": {
		caller: []string{
			"role_verb_type_nonempty",
			"role_verb_verb_canonical",
			"role_verb_verb_nonempty",
		},
		service: []string{"role_verb_live_true"},
	},
	// Роль: описание, метки, разрешения и правила прислал вызывающий, имя
	// модульной роли и её модуль — манифест; форму имени роли служба судит сама
	// (kacho#1903). Якорь яруса, живость и системность роли, которой владеет модуль,
	// ставит служба.
	"roles": {
		caller: []string{
			"access_labels_valid",
			"roles_access_label_rules_valid",
			"roles_description_check",
			"roles_labels_valid",
			"roles_owner_module_name_prefix",
			"roles_permissions_valid",
			"roles_rule_wildcards_confined",
			"roles_rules_valid",
		},
		service: []string{
			"roles_custom_name_check",
			"roles_definition_tier_xor",
			"roles_live_matches_retired",
			"roles_owner_module_is_cluster_tier",
			"roles_system_name_check",
		},
	},
	// Ключ сервисного аккаунта: описание, метки и объявленные аудитории прислал
	// вызывающий, срок — от присланного ttl. Вид, форму удостоверения, ключ и
	// его алгоритм, идентификаторы и перечень доверенных субъектов пишет служба.
	"service_account_oauth_clients": {
		caller: []string{
			"sa_oauth_clients_declared_audiences_wellformed",
			"service_account_oauth_clients_description_check",
			"service_account_oauth_clients_expires_future_ck",
			"service_account_oauth_clients_labels_valid",
		},
		service: []string{
			"service_account_oauth_clients_credential_kind_ck",
			"service_account_oauth_clients_credential_shape_ck",
			"service_account_oauth_clients_id_check",
			"service_account_oauth_clients_key_algorithm_check",
			"service_account_oauth_clients_trust_format_ck",
			"service_account_oauth_clients_trusted_subjects_array_ck",
		},
	},
	// Реестр федерации рабочих нагрузок Р4 (ADR-0003/0005/0006): доменные проверки
	// и канонические поля формирует и валидирует служба до записи в БД.
	"external_issuer_command_idempotency": nil,
	"external_issuers":                    nil,
	"external_issuer_policies":            nil,
	"external_issuer_keys":                nil,
	"external_issuer_keyset_snapshots":    nil,
	"external_issuer_key_revocations":     nil,
	"federated_subject_bindings":          nil,
	"federation_subject_fences":           nil,
	"federation_invalidation_events":      nil,
	"iori_workload_enrollments":           nil,
	// Описание и метки прислал вызывающий; форму имени служба судит сама (kacho#718).
	// Факт создателя (kaname#1003) служба берёт у принципала вызова, а не из запроса.
	"service_accounts": {
		caller: []string{"access_labels_valid", "service_accounts_description_check", "service_accounts_labels_valid"},
		service: []string{
			"service_accounts_creator_id_nonempty_ck",
			"service_accounts_creator_pair_ck",
			"service_accounts_creator_type_ck",
			"service_accounts_name_check",
		},
	},
	// Отзыв токена: идентификатор токена, причину и срок хранения прислал
	// вызывающий; отозвавшего называет служба.
	"session_revocations": {
		caller: []string{
			"session_revocations_reason_check",
			"session_revocations_token_jti_check",
			"session_revocations_ttl_future_ck",
		},
		service: []string{"session_revocations_revoked_by_check"},
	},
	// Окно запросов с адреса источника (kaname#456): полосу называет служба,
	// адрес источника ставит край, счёт ведёт служба.
	"source_request_windows": nil,
	// Очередь изменений субъекта — пишет служба.
	"subject_change_outbox": nil,
	// Семейство токенов: идентификатор, живость, отзыв и выданную область решает
	// церемония службы.
	"token_families": nil,
	// Ключ подписи порождает и ведёт служба.
	"token_signing_keys": nil,
	// Ключ доступа: описание и материал удостоверения (идентификатор, ключ,
	// алгоритм, счётчик) — из ответа аутентификатора, который прислал
	// вызывающий. Идентификатор и дескриптор человека чеканит служба, форму
	// имени служба судит сама (kacho#718).
	"user_access_keys": {
		caller: []string{
			"user_access_keys_algorithm_check",
			"user_access_keys_credential_id_check",
			"user_access_keys_description_check",
			"user_access_keys_public_key_check",
			"user_access_keys_sign_count_check",
		},
		service: []string{
			"user_access_keys_discoverability_check",
			"user_access_keys_id_form_check",
			"user_access_keys_name_check",
			"user_access_keys_user_handle_check",
		},
	},
	// Рукоятка церемонии человека: 64 случайных байта чеканит служба первой
	// церемонией регистрации ключа доступа (#351); вызывающий её не присылает.
	"user_ceremony_handles": nil,
	// Токен человека: описание и метки прислал вызывающий, срок — от присланного
	// ttl. Вид, форму удостоверения, ключ и идентификаторы пишет служба.
	"user_oauth_clients": {
		caller: []string{
			"user_oauth_clients_description_check",
			"user_oauth_clients_expires_future_ck",
			"user_oauth_clients_labels_valid",
		},
		service: []string{
			"user_oauth_clients_credential_kind_ck",
			"user_oauth_clients_credential_shape_ck",
			"user_oauth_clients_id_check",
			"user_oauth_clients_key_algorithm_check",
		},
	},
	// Отсечка токенов человека: причину прислал вызывающий; отозвавшего
	// называет служба по проверенному принципалу.
	"user_token_revocations": {
		caller:  []string{"user_token_revocations_reason_check"},
		service: []string{"user_token_revocations_revoked_by_check"},
	},
	// Человек: адрес, отображаемое имя, метки и внешний субъект прислал
	// вызывающий (арендатор либо внутренний глагол заведения личности). Состояние
	// приглашения ставит служба, но его согласие с внешним субъектом нарушает
	// присланный пустой субъект — и эта проверка остаётся полосой ввода. Носитель
	// окна темпа назначает база при чеканке личности нашей полосы (kaname#197):
	// вызывающий его не присылает, и отказ его проверки — дефект службы.
	"users": {
		caller: []string{
			"access_labels_valid",
			"users_display_name_check",
			"users_email_check",
			"users_external_id_check",
			"users_invite_status_consistency",
			"users_labels_valid",
		},
		service: []string{"users_invite_status_check", "users_own_lane_admission_carrier_check"},
	},
}

// checkValueLane — полоса проверки по переписи.
type checkValueLane int

const (
	// checkLaneUndecided — перепись о проверке не говорит ничего: отказ без
	// имени ограничения (триггер, судящий присланное), таблица вне переписи
	// либо проверка, которой в перечнях таблицы нет.
	checkLaneUndecided checkValueLane = iota
	// checkLaneCaller — значение прислал вызывающий.
	checkLaneCaller
	// checkLaneService — значение производит служба.
	checkLaneService
)

// writtenWhollyByService — объявляет ли перепись таблицу написанной службой
// целиком (`nil`): ни одно её значение не приходит от вызывающего. Адаптер,
// судящий отказ своей таблицы классом, спрашивает это здесь, а не решает сам.
func writtenWhollyByService(table string) bool {
	lanes, declared := checkValueLanes[table]
	return declared && lanes == nil
}

// checkValueLaneOf — полоса проверки `constraint` таблицы `table` по переписи.
func checkValueLaneOf(table, constraint string) checkValueLane {
	if constraint == "" {
		return checkLaneUndecided
	}
	if isLoginMethodsTable(table) {
		return checkLaneService
	}
	lanes, declared := checkValueLanes[table]
	switch {
	case !declared:
		return checkLaneUndecided
	case lanes == nil:
		return checkLaneService
	case slices.Contains(lanes.caller, constraint):
		return checkLaneCaller
	case slices.Contains(lanes.service, constraint):
		return checkLaneService
	}
	return checkLaneUndecided
}
