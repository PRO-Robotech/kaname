// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package authoritycallbacks проверяет прочитанный граф DB guards kaname#1034.
// Pins относятся к установленным телам, а не только к разрешённым именам.
package authoritycallbacks

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AssertReviewedGraph закрепляет актуальные тела рассмотренных authority callbacks
// и их private callees, включая новые корни CRUD/sequence/forward и зависимости.
// Это профиль перечисленных функций; общий обход всех установленных триггеров,
// проверка входящих писателей и точных trigger definitions остаются у вызывающих тестов.
// BEFORE/AFTER guards могут менять private TEMP receipts. Epoch/pending callbacks
// меняют metadata, catalog_changed закрывает identity.phase, signed folds пишут
// relation_fact. Canonical registration runs the selected mirror step.
// Deferred forward completion удаляет только завершённый persistent receipt.
// Owner/ACL контракты storage guards проверяются отдельно и здесь не ослабляются.
// Новое тело, callee, язык либо search_path требует нового разбора графа.
func AssertReviewedGraph(t testing.TB, ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) {
	t.Helper()
	for _, f := range []struct{ name, digest, volatility string }{
		{"authority_binding_epoch_changed", "87333063eb120126db65aea1a7a88dd51532e363e7162ec84e32e4a525f3b6f8", "v"},
		{"authority_binding_epoch_scope", "ae4b14d1640a4473eb8852512b1722b6439a178b2f1fde5fdc76dcc637e2fb30", "s"},
		{"authority_binding_mutation_scopes", "520582c7dca0731080b562c1f7dcc948391f722bf6779e7b64c7e30898518fd5", "s"},
		{"authority_group_member_row_scopes", "892302f4e4f38e2c9c016749bd6a10cadbcfa01d98ea19214500f9d6105ae6de", "s"},
		{"authority_group_member_scopes", "7304db913bb560413b1b5db276939b10d6674b12e9fceb11cac2f8c1b2f5dae1", "s"},
		{"authority_group_object_scopes", "ed9f62070e461be31342d7c4e3cfcbbb2e3542f2309b63f9592b80a46bd3cc60", "s"},
		{"authority_group_object_subject", "a264aedc8a97a6e60b92af1c14c043a27bb41e7aa0241948056b757f5bb57493", "s"},
		{"authority_policy_carrier_flush", "a7c37c306eab607cb0946ec362223ac2e7a3aef89eab24adec452287a84c546c", "v"},
		{"authority_policy_changed", "f591fb2563bd479ada38021301279f33c5f33bbb33f5683caf10075163e9c5f0", "v"},
		{"authority_policy_keys", "5bed24d2efa4e9dd3eadd3224d06031b5eeebf6785e7461ece8a4830adb46e86", "s"},
		{"authority_policy_object_account", "ae235eb8c5286d375d830c4d86f9f52d956035c49af8119d1b175173e81d7337", "s"},
		{"authority_protocol_attestation", "130a504f7da2b6780cd4e91a2c7103f9fabe765541f0f2611f900ce679ddd502", "v"},
		{"authority_protocol_catalog_changed", "974332f1dc2c6f42d12d35c49c89c201ac5deecf153f46070746ca0fcef6fbbb", "v"},
		{"authority_protocol_row_account", "36453c01ccca68634dcf0aac077f00cb17a82cb6fe9bb2406ac633380c4b4a9e", "s"},
		// The row guard checks held Binding.Create receipts and signed registration writes.
		{"authority_protocol_row_guard", "ba84402024dd09c92d92183ebcdad94d60cff44406505211b02a2e8507e75291", "v"},
		{"authority_protocol_row_scopes", "e45ac0e22f60f4dfee2d813f29a43a63d9859dc2c3551a3f4eeacf1103ee5d1d", "s"},
		{"authority_protocol_row_scopes_before_binding", "635a0ee4afa8490d61d3023caa6e15c5fc57f244e2ae4b66a2466b1714062f63", "s"},
		{"authority_protocol_statement_guard", "56cd88c55faf299b1409b9e5fee7c947f23ed5fa9e482216fe653bdcb23e3c8c", "v"},
	} {
		var source, language, volatility, settings string
		var definer bool
		var count int
		require.NoError(t, q.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.pronamespace='kaname'::regnamespace AND p.proname=$1`, f.name).Scan(&count))
		if !assert.Equal(t, 1, count, "неоднозначная authority callback function: "+f.name) {
			continue
		}
		require.NoError(t, q.QueryRow(ctx, `SELECT p.prosrc,l.lanname,p.prosecdef,p.provolatile::text,array_to_string(p.proconfig,';') FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang WHERE p.pronamespace='kaname'::regnamespace AND p.proname=$1`, f.name).Scan(&source, &language, &definer, &volatility, &settings))
		assert.Equal(t, f.digest, fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "непрочитанное тело callback: "+f.name)
		assert.Equal(t, "plpgsql", language)
		assert.True(t, definer)
		assert.Equal(t, f.volatility, volatility)
		assert.Equal(t, "search_path=pg_catalog,pg_temp", strings.ReplaceAll(settings, " ", ""))
	}
	// Resource callbacks и общий signed fold сохраняют точные body/metadata pins.
	// AFTER-consumption подтверждает actual effects в private TEMP; fold пишет
	// relation_fact только после consumed journal. Canonical command is the signed
	// mirror/parent writer after the authority bundle is prepared.
	for _, f := range []struct {
		name, digest, volatility, settings string
		definer                            bool
	}{
		{"_authority_module_seed_statement_v1", "32b09974ff0356366fc82ab8408b5446cf6fee8792e5d33538c45e22b52b0442", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_protocol_attestation_v1_body", "2c6a618c91d3b7fff8a5e23734d8d7815d6c38cb9b82adacd2e472202584fc54", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_compare_legacy_write_allowed_v2", "03256f78ee7927bdaf33de3e3253638159353d55866f315ab0517f5e3f0ecbcc", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_producer_resource_v2", "253224c60e5e78f0c262098f431f96b70000b84d5c184b71f7e00e0a674f0491", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_manifest_v2", "27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_manifest_projection_v1", "58a596ee5db1133a14b969f8a11e852965dafd3ffd4a3cdb02aa93c039864941", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_producer_projection_v1", "ae7c519c17008cc1b509729d41251152180a17948b77c81290f822cebfcf02c5", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_validate_write_projection_v1", "90ae833648360b5bc15c603ab0e2a66c21d9248eb76380f53b29af955ab8f7a7", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_match_selector_v1", "19b7dc0be8c2f1bf9b52942baf08f4d796fd308324f785b67e9b61d4c35178f9", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_row_image_v2", "f6c7bdc6437dd7e32592f53af7795438fc97164a8ed1d33f7d9522e659548e42", "i", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_key_array_v2", "ec975c9c1dd185c9582596cbc96c7916c26f93b20d91c7c9eefb5ef22755d7a1", "i", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_preheld_key_v2", "77d85a114d79fb9d60470f0bdd63e2f688d5164fd5a225c5cebef10e43da78ea", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_validate_write_v2", "5c23474b0f22450ecdba09471ca712f00c0af395fae5910470e38ea7f79ea443", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_write_v2", "cdb26211660f6fc89ee193516c9bc7cfa3e3bdcd427d3cf71c17c4a047272c2f", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_side_v2", "a38b14726e06f500616f101649fc89da7be25a3a609a522aa8553cb84ead15b6", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_consume_outbox_v2", "d91f9262b60ef7014532419fa24fd2531ed590212e37586aa32099dbd12c53f1", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_consume_required_v2", "bd7a01d98ea43352b70a5118140e93c04a0a4914f6526b054a1b85c220b13fe8", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_require_completion_v2", "8047f0ba0196eb1cff0b51a18a0ed35003cc7a9e09f8f3639cb087a63b29263d", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_effect_applied_v2", "3a2caad806355386ac48e3ee2f3f2e17909b5adf8d5316a87c8de7fe8226a13e", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_policy_epoch_monotonic_v2", "c8b62494628d305d0bc031154f07f1aef6dd3df936801a387e593ca4eb1f2d94", "v", "search_path=pg_catalog", false},
		{"authority_audit_id_guard_v2", "0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_audit_applied_v2", "b43a45a017d3b646301d3b0eb746d46ae7ee7d3a0539b2c8b91600c5a4c697a3", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_audit_statement_guard_v2", "cc9fd152b1c8fa68a65eb6451baf977a12b0866cc52668254280265f10f9271c", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_reconcile_id_guard_v2", "65a082068a1279c640a8c57d002ef4ef31c4e8dd4a146006ce70bbdcc86c558b", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_reconcile_applied_v2", "9c8514fc851017709d8dc63db0b71599df6681f04091dd7672cdc12f99045482", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_reconcile_statement_guard_v2", "d4a7e5cdc6f1a9d5e1734b6483fe8625a3372b665212fec285f034229fbcb587", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_registration_binding_guard_v2", "bf6427e04e1ea50d3f56d18dbaa54d9b9b9c35abdc07d71be989c84e4d28f777", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_registration_binding_applied_v2", "1848605707d774cab3b13d47753021747798c3cf6feb61bb41a7eeed27bbbe30", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_subject_change_id_guard_v2", "8b19ee8ca58cf3e45db754945528aeab15f31d9e85edb1d93074102a2fd0decd", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_subject_change_applied_v2", "fa776df6d3b95dadb13fa1684424b2db105b21f5b8862bd045680fb8129d094e", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_subject_change_statement_guard_v2", "600129602604e3cac17840ff155738e5c886677cd8be781b62b9b29f2fe785b0", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_resource_registration_command_values_v2", "210edfbfd20748e3c006b5b6b800626cd230dc169bbf873bd73ac9d1089b5135", "v", "search_path=pg_catalog,pg_temp", true},
		{"resource_registration_command_apply", "9d82c377dc275738517e703241d8245234c6aaa896a1e2c2d7f1c8f66c8344ed", "v", "search_path=pg_catalog,kaname", false},
		{"resource_registration_locks_writers", "296db8b4f26f47e0189ce71b01295d5e2ff8e5a8f40b8cdf9807fac347a787c0", "v", "search_path=pg_catalog,pg_temp", true},
		{"relation_fact_fold_row", "92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004", "v", "", false},
		{"authority_resource_fold_body_v2", "09f123a5e078b9056093c369c50507d0c7886f48151c450a36f5e0ec1f83ca5a", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_unregistration_operation_acl_v2", "075c20b7bb9f2d06dec73df64186da0b9d4bcc500b99fcbc28ef9b4f21ce7fea", "i", "search_path=pg_catalog,pg_temp", true},
	} {
		var source, language, volatility string
		var settings *string
		var definer bool
		var count int
		require.NoError(t, q.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace='kaname'::regnamespace AND proname=$1`, f.name).Scan(&count))
		if !assert.Equal(t, 1, count, "неоднозначный Resource callback: "+f.name) {
			continue
		}
		require.NoError(t, q.QueryRow(ctx, `SELECT p.prosrc,l.lanname,p.prosecdef,p.provolatile::text,array_to_string(p.proconfig,';') FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang WHERE p.pronamespace='kaname'::regnamespace AND p.proname=$1`, f.name).Scan(&source, &language, &definer, &volatility, &settings))
		assert.Equal(t, f.digest, fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "непрочитанное тело Resource callback: "+f.name)
		assert.Equal(t, "plpgsql", language)
		assert.Equal(t, f.definer, definer, "режим callback: "+f.name)
		assert.Equal(t, f.volatility, volatility)
		actualSettings := ""
		if settings != nil {
			actualSettings = strings.ReplaceAll(*settings, " ", "")
		}
		assert.Equal(t, f.settings, actualSettings, "search_path callback: "+f.name)
	}

	// Дополнительные private callees и новые trigger roots актуальной схемы.
	// Единственная SQL-функция имеет собственный точный language pin; допуска
	// произвольного языка, нового overload или второго digest здесь нет.
	// Audit roots 151500 теперь читают _authority_audit_binding_store_v3:
	// чужие TEMP, исчезнувший witness и несовпавший backend/xid/invoker
	// отвергаются; bootstrap/reconcile требуют owner receipt и прежние locks.
	// Binding-ветка идёт в уже закреплённый _authority_binding_mirror_store_v3,
	// проверяет точную active audit row/preheld key, затем потребляет эту row.
	// Ordinary audit не получает нового admission; UPDATE/DELETE/TRUNCATE
	// при binding program запрещены. Старый Resource exact-step guard сохранён.
	// Role completion сверяет итоговые селекторы и закрывает их в private TEMP.
	// Binding DELETE записывает witness только для удержанного поколения при
	// обычном signed withdrawal или подготовленном удалении области.
	for _, f := range []struct {
		name, signature, digest, language, volatility, settings string
		definer                                                 bool
	}{
		{"access_labels_immutable_v1", "access_labels_immutable_v1()", "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_account_create_full_insert_origin_v1", "_authority_account_create_full_insert_origin_v1()", "0947440d173bf9a32ca6858a129b5c590a6149683b5d03aed69cb14a7330c637", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_account_create_gen1_insert_origin_v1", "_authority_account_create_gen1_insert_origin_v1()", "40b1ed222192fae5c1788f7b8f6ecc8fd106413ce0d7ff1b9bf4971b4711755b", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_project_create_full_insert_origin_v1", "_authority_project_create_full_insert_origin_v1()", "cb2a8de964777160017e1da89de2bc027ab51624d18a082fc91270e76d89e772", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_project_create_gen1_insert_origin_v1", "_authority_project_create_gen1_insert_origin_v1()", "a0cd712a91bd6901b49ecd9744b9af1be4b0bf1e86c2a96773c09851810426af", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_resource_first_registration_mirror_origin_v1", "_authority_resource_first_registration_mirror_origin_v1()", "83e17aa04292b13f4c7dfe8eb11474b2c2149730ef0a17f335f881b7e15ff781", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_resource_first_registration_mirror_step_v1", "_authority_resource_first_registration_mirror_step_v1()", "a70cbd5452a9b6f35364a5113fe803e2a082434169fc435e4f2a7b8af2030b7a", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_audit_binding_store_v3", "_authority_audit_binding_store_v3()", "77412a99e3ea64432ee6ffe551d84ae7eae02bc2e0be1cbbe8e15941b407f595", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_binding_mirror_before_write_v3", "_authority_binding_mirror_before_write_v3(text,text,jsonb,jsonb)", "91ee46ad24bb6267178100747185c18546bd1f01566e7b2780403f60c8995854", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_binding_mirror_store_v3", "_authority_binding_mirror_store_v3()", "94398fb5e832f685ced7c84e6975e21e04729db15a39893977cce3dc32809b61", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_aux_statement_v3", "_authority_crud_aux_statement_v3()", "8d2c6a5f46066b400d9c42c158a337eb784a405c895145beedc7205133be7bc6", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_aux_write_v3", "_authority_crud_aux_write_v3()", "5b549be379610152a2c2efc86836606fb82c298d885be0125cee3b535cf8cd32", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_intent_v3", "_authority_crud_intent_v3(jsonb)", "52dbbfd57f64c902fbf089920d3bcdedf45ec2a6c4c1bdf5ac665062cecca809", "plpgsql", "i", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_manifest_domain_v3", "_authority_crud_manifest_domain_v3(jsonb)", "afbe1277600f8ec9aefc282bc668cf98b6d31a865b0c884dbce689b93d44d01e", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_require_completion_v3", "_authority_crud_require_completion_v3(jsonb)", "9a9d56a95bbb255d52eeddf6c07a6f5e5663490ded6d8a558d097848a885d75c", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_step_complete_v3", "_authority_crud_step_complete_v3(jsonb,integer)", "6a1951e0f4eb8b4dcd3a417f68938ac5e4771f04b1cf085938994dc45130e146", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_crud_unique_key_v3", "_authority_crud_unique_key_v3(text,jsonb)", "b7407a60f467821e6fe19c697ea37079807dbd5bed88c51a4ad645de731cf5b3", "plpgsql", "i", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_anchor_complete_v4", "_authority_forward_anchor_complete_v4()", "0d9fdf6c02abe69e333b5584eee4628cafb7ec37849b7820e33aba4bea4396f1", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_complete_v4", "_authority_forward_complete_v4(uuid)", "06cfcd8f144243fc529aacba57f452b0913cc6d5b1ab6bf2daf7c4e6a9a38290", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_context_v4", "_authority_forward_context_v4()", "67a9f0c6d896048f52b3eeb396250c7e33e16ab3170b874734154197d247dd5c", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_custody_v4", "_authority_forward_custody_v4()", "c5d84795becb1a5b12efc89bb553ac12db864c5ce31c90272041b15a09cd59b4", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_program_v4", "_authority_forward_program_v4(uuid)", "d1100eb62bfc267ed7cc58d4d0cd0194f42b6285f8f465939381b60161607cca", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_row_v4", "_authority_forward_row_v4(bigint,jsonb,boolean)", "31eb7a5ae8eec2af1f31d7aa9e55d49c80e787838ec3a34130de6db4b3dcc56f", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_forward_shape_v4", "_authority_forward_shape_v4()", "ef281d009e6201f0c03e49cfc049b4950290fe1953bb05b3638536b45b0d66aa", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_group_add_complete_v3", "_authority_group_add_complete_v3()", "158eca8cc62068a844f08ce5f746ad909a504fb429567d11c30d6f496dcd17eb", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_group_add_program_v3", "_authority_group_add_program_v3()", "e78556f1ccd014face052206b727651ce7e238bc9c3706f5a8d65f1f6559cce4", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_group_add_row_v3", "_authority_group_add_row_v3(text,text,jsonb,jsonb)", "a5973b00860baf37167efaf588cd3f3fe492248214708e3db6fa94ad7367590a", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_group_add_statement_v3", "_authority_group_add_statement_v3(text,text)", "b2bad5333c59b9db498767c0a6546c089633f849799ab87efa991183ee799b11", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_group_add_subject_v3", "_authority_group_add_subject_v3(text,text,jsonb)", "93f1e1147874032a6e7f4e1c08ad7651148e6ec5f25da7ffc2486d234ae14a8c", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_protocol_snapshot_v3", "_authority_protocol_snapshot_v3()", "f994c63975e86be78b2854a4f51aed55e615ad2c380b0f58fc1e0390662fc30a", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_resource_before_write_v3", "_authority_resource_before_write_v3(jsonb,text,text,jsonb,jsonb)", "10cfd5fcbe108b1f0b62f688d7ae80b72e34a536593fae3343c730cc0cb82da5", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_protocol_catalog_changed_v3", "_authority_protocol_catalog_changed_v3()", "974332f1dc2c6f42d12d35c49c89c201ac5deecf153f46070746ca0fcef6fbbb", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_role_actor_login_current_v1", "_authority_role_actor_login_current_v1()", "3b4de3896eb2537e092a47d6ab826e9945fc8f06d7daf5298d397a27fdfe4376", "plpgsql", "s", "search_path=pg_catalog,pg_temp", false},
		{"_authority_binding_gen1_create_frame_v1", "_authority_binding_gen1_create_frame_v1(jsonb)", "676b41f1a858596c7a32392018b71864eee84f2185076e869dde3643f0e5b30c", "plpgsql", "s", "search_path=pg_catalog,pg_temp", false},
		{"_authority_role_retention_projection_closed_v1", "_authority_role_retention_projection_closed_v1()", "a790b0d1a62561c9aa926e9d0b6be19ff72e65a2b0ecbff1fd1e1118bd114ee5", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_role_retention_projection_complete_v1", "_authority_role_retention_projection_complete_v1(uuid)", "8302a539a6da1c6b9df8af3b2bbfe25d742ce8f8857f9b3e045df52959f9fca4", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_sequence_complete_v3", "_authority_sequence_complete_v3()", "39271297da7c5d22b69c974ef765e8b7d4963147eff28bf6f54bc5b3e84efe46", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_sequence_excluded_v3", "_authority_sequence_excluded_v3(oid)", "eb4872a7f8c5bb7c40564e17fcc1928eac64bdbd8ac2e5609d261bd9ad36594b", "sql", "s", "search_path=pg_catalog,pg_temp", true},
		{"_authority_sequence_expected_v3", "_authority_sequence_expected_v3()", "e318cafb455438dd9a40e3c2cec7cc2d88daedf4307dd1e43248175005ab045b", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_native_delete_batch_read_v4", "authority_native_delete_batch_read_v4()", "79e71a95aac2ded09885f8c65165ad8ac169ef3b7f09bbda82a11ce1baec80f9", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_native_delete_batch_begin_v4", "_authority_native_delete_batch_begin_v4()", "d5f062e5543ded46945e843444184aed9f958ee776d63413095cc98c0ad5bd10", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_native_delete_batch_end_v4", "_authority_native_delete_batch_end_v4()", "3b8173b76b57f85ae4f73287e25b6e143a40c72a13d1423bf6ee218fa04d65fa", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_native_delete_batch_graph_v4", "_authority_native_delete_batch_graph_v4()", "6ba04241af7a5d5c065010c9481db0708930d561b00139b4938a8096f2fd984e", "plpgsql", "s", "search_path=pg_catalog,pg_temp", true},
		{"_authority_native_write_weights_v4", "_authority_native_write_weights_v4(jsonb)", "907111b7e806c46a660311a6a97fcc2ab2f86ea0430260fb501306f0e2ef522e", "plpgsql", "s", "search_path=pg_catalog,pg_temp", true},
		{"_authority_native_write_closure_v4", "_authority_native_write_closure_v4()", "a6da6a23e1899bf23d71ba4c5969f66cdfe15a4038fb9a89223df803b74c0e14", "plpgsql", "s", "search_path=pg_catalog,pg_temp", true},
		{"authority_native_write_arm_v4", "authority_native_write_arm_v4(uuid)", "ec1e1600c2673f4d02947f7dca7b4a719abc794a91d0045bad38fc2c642e5638", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_native_write_read_v4", "authority_native_write_read_v4()", "f6a0242967e246de3f3d305655783afd29ed8bef4f4e8d95a8821c965aa33e9c", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_metadata_mirror_command_v1", "_authority_metadata_mirror_command_v1()", "519e6044189b001f6a6b3d94b9e68690ae6491a9fb2e5d309f6b9ca717d14e5a", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_metadata_mirror_ordinary_command_v1", "_authority_metadata_mirror_ordinary_command_v1()", "e1fc6d44aa691e22291ce90c09b739465c863e04e644b50f9367ae20e88b2088", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_role_move_root_trigger_v1", "_authority_role_move_root_trigger_v1(oid,jsonb,jsonb,text,text)", "347ce6b789b9a8334216f7a202949fd833ead9154bf0178371536078ccf9f523", "plpgsql", "v", "search_path=pg_catalog,pg_temp", false},
		{"_authority_sequence_header_v3", "_authority_sequence_header_v3()", "375b51310e57a7016673ba26f5b9925d59e67a2599ba74fe9c11d3f5bf9c70f5", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_sequence_probe_v3", "_authority_sequence_probe_v3()", "2e2a3266993eadee820fba438960cde53cf25cd05a4e806661e8d62664f075c3", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"_authority_sequence_store_v3", "_authority_sequence_store_v3()", "adca627a6c7ce9b1ee755a231793134d5ebcc372f370c694cbac3f067fb471d2", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_crud_fga_id_applied_v3", "authority_crud_fga_id_applied_v3()", "8d2faf43ec7fb0b4d0012a20f0f0c6cd7ef0199cbe8826ba664d5c535ab9dd17", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_crud_fga_id_guard_v3", "authority_crud_fga_id_guard_v3()", "4f795761c7118bfb6f96a2e9505a35aa948577ad1abe437802289a670da57e84", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_crud_journal_applied_v3", "authority_crud_journal_applied_v3()", "d8238730f4bb3d9754ddc7108ad4dc70b348494f51b2dea1567b06cd69e9c7e2", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_crud_sequence_guard_v3", "authority_crud_sequence_guard_v3()", "4132523d01f6ddd5e893fa0c21ad9c2c944009dc8e968dc7228e5de3e8bf9ce0", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_crud_unique_guard_v3", "authority_crud_unique_guard_v3()", "5e8dbb8ba000bde51e8aa64c8e2fb708666f4822bb677a059adc623b0b45eb7d", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_group_add_fold_v3", "authority_group_add_fold_v3(text,jsonb,timestamptz)", "cb582cd47c5e210fa7f4c4a4c0a211ba1b120b455ce9a868a453d05335a2d1ef", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_resource_catalog_held_v2", "authority_resource_catalog_held_v2(text,text)", "253b7e0162038d53d4541789d1f69cbf8945123c865a4133966b713fffe9f4f2", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_sequence_expectation_complete_v3", "authority_sequence_expectation_complete_v3()", "aef5c1e0bfa60d5587aa8c0f342b3f5df1166a1a699af56019f5bdf36e856c99", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_sequence_origin_v3", "authority_sequence_origin_v3()", "ac51b64c573842e4bb8ff517e80c6de65923729eaaa33a8abfebf01140d61afd", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_sequence_program_applied_v3", "authority_sequence_program_applied_v3()", "672de8289e428fbad854310431c5165d497ab44a263f8e16d7e7360de2eaef1a", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"authority_sequence_program_completion_v3", "authority_sequence_program_completion_v3()", "055164a539031177a7605113484f5667702c9074b84d03ab1a827cd614b66e35", "plpgsql", "v", "search_path=pg_catalog,pg_temp", true},
		{"registration_catalog_fence_ensure", "registration_catalog_fence_ensure(text,text)", "b14e6b304459d37dfe0add18ce5e592dc859097d48f2be56957ff505b79f802a", "plpgsql", "v", "search_path=pg_catalog,kaname", false},
	} {
		var source, language, volatility string
		var settings *string
		var definer bool
		var count int
		require.NoError(t, q.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace='kaname'::regnamespace AND proname=$1`, f.name).Scan(&count))
		if !assert.Equal(t, 1, count, "неоднозначный callback актуальной схемы: "+f.name) {
			continue
		}
		require.NoError(t, q.QueryRow(ctx, `SELECT p.prosrc,l.lanname,p.prosecdef,p.provolatile::text,array_to_string(p.proconfig,';') FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang WHERE p.oid=pg_catalog.to_regprocedure('kaname.'||$1)`, f.signature).Scan(&source, &language, &definer, &volatility, &settings))
		assert.Equal(t, f.digest, fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "непрочитанное тело callback актуальной схемы: "+f.name)
		assert.Equal(t, f.language, language, "язык callback: "+f.name)
		assert.Equal(t, f.definer, definer, "режим callback: "+f.name)
		assert.Equal(t, f.volatility, volatility, "volatility callback: "+f.name)
		actualSettings := ""
		if settings != nil {
			actualSettings = strings.ReplaceAll(*settings, " ", "")
		}
		assert.Equal(t, f.settings, actualSettings, "search_path callback: "+f.name)
	}
	assertMembershipPageCallbacks(t, ctx, q)
	// Finish the read-only footprint before accepting any registration evidence.
	if t.Failed() {
		t.FailNow()
	}
}

// Membership generation and page revisions write only their private witness
// tables. The queue's deferred trigger drains page_changes into page_revisions.
// The scope resolver calls the already pinned account and group scope helpers.
func assertMembershipPageCallbacks(t testing.TB, ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) {
	t.Helper()
	for _, f := range []struct {
		signature, digest, language, volatility, result string
		definer, strict, returnsSet, exported           bool
	}{
		{"kaname_history.track_membership()", "138502fa3e119b8a46486740e0ca5a730766e42c066c77dbd6fb91e3b62310a0", "plpgsql", "v", "trigger", true, false, false, false},
		{"kaname.bind_membership_generation()", "6820adf40b623d6f79b3d368a74c7f69faf2ed591127f6aed00a4e51ac8e8608", "plpgsql", "v", "trigger", true, false, false, false},
		{"kaname_history.login_basis(text,text)", "7099098d4ad2d9f5f6f4f2ff68bcbf113f1a0df7639efd927cd5a0d84a18f802", "sql", "s", "uuid", false, true, false, false},
		{"kaname.membership_access_allowed(text,text)", "1377d1aeb370e89d770d63890c70066a10a714ac230a953ebe112fdf1a2d0ea9", "sql", "s", "bool", true, false, false, true},
		{"kaname.membership_generation_matches(text,text,uuid)", "0eec6d45481717361dd8923af6500efb1df5a7f8f5511598c1dc4bab20505365", "sql", "s", "bool", true, true, false, true},
		{"kaname.operation_live_session(text,text,text)", "e55619d455838909ad2984b25411d58d275f19188d75f3759fe2b70a0c1681a1", "sql", "s", "record", false, false, true, true},
		{"kaname_history.binding(text,text,text)", "303d637c8acad651faa96ea6f237c3eda8c3acb3f9a55b937962a89779d0a68e", "sql", "s", "jsonb", false, true, false, false},
		{"kaname_history.queue_page_changes()", "f6db8927b637a3d6cbc26cda0db813e7e630e68732089f466a9982fd9a0b508c", "plpgsql", "v", "trigger", true, false, false, false},
		{"kaname_history.page_scopes(text,jsonb,boolean)", "f5c20b26135264a19faa8620f5500ea22c05d8b5f477734944b86282df9bab1a", "plpgsql", "s", "text", false, false, true, false},
		{"kaname_history.flush_page_changes()", "b4cf8c501e5c3e223c4d2af1191db218628a2d44758fee3ff136d1c1856228fe", "plpgsql", "v", "trigger", true, false, false, false},
		{"kaname.read_page_visibility(text,text[])", "3b2221a8f2371e8e9a480418a5dadcde089bdbcc446ac09ea55c091f6cc76d18", "plpgsql", "s", "text", true, false, false, true},
		{"kaname_history.membership_expansion(text,text)", "2306a58bb1bdcaecb83379448781d17972ea7a5b49e57aa61d7192b28224e6f4", "plpgsql", "v", "void", false, true, false, false},
		{"kaname_history.record_membership_access(text,bytea,text,text,text,text,uuid,bigint,boolean,text)", "389a08e326d3a8abb445d9661b061267f26ee368c39154a213e4831c49677b99", "plpgsql", "v", "text", false, true, false, false},
	} {
		var source string
		var exact bool
		require.NoError(t, q.QueryRow(ctx, `SELECT p.prosrc,
    p.prokind='f' AND l.lanname=$2 AND p.provolatile::text=$3
    AND p.prosecdef=$4 AND p.proisstrict=$5 AND p.proretset=$6
    AND p.prorettype=pg_catalog.to_regtype('pg_catalog.'||$8) AND p.pronargdefaults=0 AND p.provariadic=0
    AND p.prosupport=0 AND p.protrftypes IS NULL AND p.probin IS NULL AND p.prosqlbody IS NULL
    AND p.proparallel='u' AND NOT p.proleakproof
    AND p.proowner=n.nspowner
    AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass)
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
    AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc sibling
        WHERE sibling.pronamespace=p.pronamespace AND sibling.proname=p.proname AND sibling.oid<>p.oid)
    AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND
              (NOT $7::boolean OR a.grantee<>0 OR a.grantor<>p.proowner OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
    AND (NOT $7::boolean OR EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE a.grantee=0 AND a.privilege_type='EXECUTE'))
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE p.oid=pg_catalog.to_regprocedure($1)`, f.signature, f.language, f.volatility,
			f.definer, f.strict, f.returnsSet, f.exported, f.result).Scan(&source, &exact), "%s", f.signature)
		assert.Equal(t, f.digest, fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "тело callback %s", f.signature)
		assert.True(t, exact, "метаданные callback %s", f.signature)
	}
}
