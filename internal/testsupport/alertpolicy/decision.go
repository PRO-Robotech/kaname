// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package alertpolicy связывает семейства метрик Kaname с поставляемыми правилами
// или решением об отдельной диагностике. Источники и выражения проверяются независимо.
package alertpolicy

// Rules перечисляет правила, в условиях которых участвует семейство.
func Rules() map[string][]string {
	return map[string][]string{
		"kacho_grpc_server_handled_total":                         {"KanameRPCErrorRate"},
		"kaname_access_key_login_outcomes_total":                  {"KanameAccessKeyBindingMismatch", "KanameLoginLaneFailing"},
		"kaname_access_key_refusals_total":                        {"KanameAccessKeyBindingMismatch"},
		"kaname_access_key_sign_count_regressions_total":          {"KanameAccessKeySignCountRegressed"},
		"kaname_address_verification_outcomes_total":              {"KanameLoginLaneFailing"},
		"kaname_authz_check_decisions_total":                      {"KanameAuthzErrors"},
		"kaname_authz_check_duration_seconds":                     {"KanameAuthzSlow"},
		"kaname_build_info":                                       {"KanameSigningKeySweeperSilent"},
		"kaname_client_token_outcomes_total":                      {"KanameClientTokenIssuanceBroken", "KanameClientTokenRefusalRate"},
		"kaname_db_pool_empty_acquire_total":                      {"KanamePoolSaturated"},
		"kaname_email_change_outcomes_total":                      {"KanameLoginLaneFailing"},
		"kaname_expired_credential_reclaim_enabled":               {"KanameExpiredCredentialReclaimStalled"},
		"kaname_expired_credential_reclaim_passes_total":          {"KanameExpiredCredentialReclaimFailing", "KanameExpiredCredentialReclaimStalled"},
		"kaname_identities_total":                                 {"KanameIdentityGrowthSpike"},
		"kaname_identity_ledger_samples_total":                    {"KanameIdentityLedgerUnsampled"},
		"kaname_login_outcomes_total":                             {"KanameLoginLaneFailing", "KanameLoginVerifierCapacityExhausted"},
		"kaname_lro_inflight":                                     {"KanameLROBacklog"},
		"kaname_lro_reconcile_errors_total":                       {"KanameReconcileErrors"},
		"kaname_lro_terminal_write_failures_total":                {"KanameLROStranded"},
		"kaname_mail_outcomes_total":                              {"KanameMailUndeliverable"},
		"kaname_outbox_oldest_pending_age_seconds":                {"KanameOutboxStuck"},
		"kaname_password_verification_outcomes_total":             {"KanameLoginLaneFailing", "KanameLoginVerifierCapacityExhausted"},
		"kaname_password_verifier_ceremony_share_exhausted_total": {"KanameLoginVerifierCapacityExhausted"},
		"kaname_readiness_dependency_checks_total":                {"KanameReadinessDependencyUnready", "KanameReadinessUnprobed"},
		"kaname_recovery_completion_outcomes_total":               {"KanameLoginLaneFailing"},
		"kaname_recovery_request_outcomes_total":                  {"KanameLoginLaneFailing"},
		"kaname_registration_outcomes_total":                      {"KanameLoginLaneFailing"},
		"kaname_second_factor_presentations_total":                {"KanameLoginVerifierCapacityExhausted"},
		"kaname_second_factor_refusals_total":                     {"KanameLoginLaneFailing"},
		"kaname_self_service_store_failures_total":                {"KanameLoginLaneFailing"},
		"kaname_signing_key_events_total":                         {"KanameSigningKeySweeperSilent"},
		"kaname_step_up_access_key_outcomes_total":                {"KanameAccessKeyBindingMismatch", "KanameLoginLaneFailing"},
	}
}

// Diagnostics возвращает причины, по которым для семейства нет отдельного правила.
// Группы перечислены поимённо, чтобы новое семейство потребовало решения.
func Diagnostics() map[string]string {
	out := map[string]string{}
	record := func(reason string, names ...string) {
		for _, name := range names {
			if _, ok := out[name]; ok {
				panic("повтор решения для " + name)
			}
			out[name] = reason
		}
	}
	record("Длительность зависит от метода и времени жизни потока. Общий порог скроет отклонения отдельных методов.",
		"kacho_grpc_server_handling_seconds",
		"kacho_grpc_server_stream_seconds",
	)
	record("Создание, использование и отзыв зависят от действий пользователей. Отказы проверяются отдельно.",
		"kaname_access_key_events_total",
		"kaname_second_factor_events_total",
	)
	record("Показатель объединяет ожидаемые отказы и рабочие исходы. Разбирать по причине вместе с ошибками входа.",
		"kaname_basic_credential_outcomes_total",
		"kaname_ceremony_outcomes_total",
		"kaname_human_session_no_session_total",
		"kaname_own_keyset_outcomes_total",
		"kaname_presented_credential_outcomes_total",
		"kaname_token_introspection_outcomes_total",
	)
	record("Повторная сверка прав сама по себе штатна. Задержку доставки оцениваем по возрасту очереди.",
		"kaname_binding_converge_total",
	)
	record("Размер выдачи зависит от числа объектов и правил. Использовать для оценки нагрузки по профилю установки.",
		"kaname_binding_materialization_objects",
		"kaname_binding_materialization_tuples",
	)
	record("Администратор создаётся однократно при установке. Результат проверяют при запуске.",
		"kaname_bootstrap_admin_attempts_total",
	)
	record("Частота обновления зависит от публикаций. Сбой зависимости проверяет готовность сервиса.",
		"kaname_catalog_snapshot_refreshes_total",
	)
	record("Показатели нужны для разбора ёмкости и конкуренции за пул. Дефицит подключений проверяет KanamePoolSaturated.",
		"kaname_db_pool_acquire_total",
		"kaname_db_pool_acquire_wait_seconds_total",
		"kaname_db_pool_acquired_conns",
		"kaname_db_pool_canceled_acquire_total",
		"kaname_db_pool_constructing_conns",
		"kaname_db_pool_idle_conns",
		"kaname_db_pool_max_conns",
		"kaname_db_pool_total_conns",
	)
	record("Количество просроченных записей может быть нулевым. Сбои и пропуски прохода проверяются отдельно.",
		"kaname_expired_credential_reclaim_rows_found_total",
		"kaname_expired_credential_reclaim_rows_reclaimed_total",
	)
	record("У приглашений нет минимального потока. Проверять исход каждого письма и состояние почтового канала при разборе доставки.",
		"kaname_invite_mail_intents_total",
		"kaname_invite_mail_outcomes_total",
	)
	record("Переход на резервный источник может быть штатным. Разбирать вместе с отказами выдачи и доступностью источника.",
		"kaname_issuing_source_fallbacks_total",
		"kaname_registry_token_source_fallbacks_total",
	)
	record("Размер выборки и число проверок зависят от фильтра и страницы. Порог задаётся на конкретный запрос.",
		"kaname_list_permission_checks",
		"kaname_list_rows_scanned",
	)
	record("Запросы с ошибками формы и превышения квоты могут быть штатными отказами. Сопоставлять с объёмом входа.",
		"kaname_login_form_refusals_total",
		"kaname_login_rate_limit_refusals_total",
	)
	record("Доля неподтверждённых источников зависит от доверенных прокси конкретной установки. Проверять настройку маршрута.",
		"kaname_login_source_unknown_total",
	)
	record("Калибровка зависит от процессора и настроек установки. Сверять распределение между классами при смене среды.",
		"kaname_login_timing_calibrations_total",
		"kaname_login_timing_class_cost_seconds",
		"kaname_login_timing_envelope_seconds",
	)
	record("Отдельный сбой завершения сессии проверять по журналу запроса. Для порога частоты нужен объём попыток выхода.",
		"kaname_logout_store_failures_total",
	)
	record("Проходы, повторы и восстановление операций отражают работу механизма восстановления. Следить за окончательными сбоями и незавершёнными операциями.",
		"kaname_lro_orphans_recovered_total",
		"kaname_lro_reconcile_runs_total",
		"kaname_lro_terminal_write_retries_total",
	)
	record("Изменения зависят от установки и публикаций. Проверять применённую редакцию и итог сверки при доставке.",
		"kaname_module_catalog_applies_total",
		"kaname_module_catalog_resettled_projections_total",
		"kaname_module_catalog_retired_rows_total",
		"kaname_role_rule_ref_reseeds_total",
		"kaname_role_verb_reseeds_total",
	)
	record("Глубина и скорость зависят от потока и направления. Для общей задержки используется возраст старейшей ожидающей записи.",
		"kaname_outbox_backlog_depth",
		"kaname_outbox_backlog_depth_by_direction",
		"kaname_outbox_delivered_total",
		"kaname_outbox_oldest_pending_age_by_direction_seconds",
		"kaname_outbox_scans_total",
	)
	record("Уже отложенная проблемная запись остаётся в счётчике до разбора. Сверять с журналом и результатом повторной обработки.",
		"kaname_outbox_poisoned_count",
	)
	record("Разовый сбой сканирования может пройти при повторе. Разбирать вместе с возрастом очереди и готовностью базы.",
		"kaname_outbox_scan_failures_total",
	)
	record("Результат проверки пароля и обновления материала зависит от политики и состава входов. Анализировать по исходу.",
		"kaname_password_breach_check_total",
		"kaname_password_material_rewrite_total",
	)
	record("Шаги после фиксации регистрации разбираются по операции и результату публикации. Их количество зависит от состава ресурса.",
		"kaname_register_postcommit_steps_total",
	)
	record("Способ получения учётных данных зависит от настройки источника. Проверять состав при изменении поставки.",
		"kaname_registry_token_credential_kind_total",
	)
	record("Состав решений зависит от правил, каталога и входных запросов. Использовать для разбора причины отказа.",
		"kaname_relation_verdict_early_stopped_total",
		"kaname_relation_verdict_label_arm_grounds_total",
		"kaname_relation_verdict_undeclared_type_denials_total",
	)
	record("Периоды хранения и расписание отличаются по таблицам. Сверять сбои с последним успешным проходом по той же таблице.",
		"kaname_retention_pass_failures_total",
		"kaname_retention_passes_total",
		"kaname_retention_rows_removed_total",
	)
	return out
}
