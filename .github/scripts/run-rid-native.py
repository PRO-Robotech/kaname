#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Штатный производитель нативных RID. Сводка не содержит закрытые данные прогона."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "github.com/PRO-Robotech/kaname/cmd/kaname"
# Имена прямых подтестов после замены пробелов на подчёркивания в testing.T.Run.
CATALOG_PUBLICATION_SUITE = "catalog-publication-two-replicas"
CATALOG_PUBLICATION_TEST = "TestCatalogPublicationTwoNativeReplicas"
PUBLISHED_FULL_POSITIVE_SUITE = "iam-published-full-positive"
PUBLISHED_FULL_POSITIVE_TEST = "TestPublishedFullPositiveNewman"
PUBLISHED_FULL_POSITIVE_CHILD = "PublishedFULL"
PUBLISHED_FULL_POSITIVE_IDENTITY = f"{PUBLISHED_FULL_POSITIVE_TEST}/{PUBLISHED_FULL_POSITIVE_CHILD}"
PUBLISHED_FULL_POSITIVE_PHASE = "published-full-positive"
PUBLISHED_FULL_POSITIVE_CASE = "IAM-PUBLISHED-FULL-POSITIVE"
PUBLISHED_FULL_POSITIVE_COLLECTION = (
    ROOT / "tests/newman/collections/owned/iam-published-full-positive.postman_collection.json"
)
PUBLISHED_FULL_POSITIVE_DIGEST = "2fec09965b17aa0a29fd778f9bff8fc1f68e9be6b28315fe167151997d0a90a4"
PUBLISHED_FULL_POSITIVE_LEAVES = (
    ("register-child", 0, "POST", 200, 2, 0),
    ("plan-publication", 1, "POST", 200, 2, 0),
    ("apply-publication", 2, "POST", 200, 3, 0),
)
PUBLISHED_FULL_POSITIVE_ROUTES = (
    "/iam/v1/childRegistrations:register",
    "/iam/v1/catalog/modules/{module}:planPublication",
    "/iam/v1/catalog/modules/{module}:applyPublication",
)
SRCI04_INITIALIZER_SUITE = "srci04-restored-initializer"
SRCI04_INITIALIZER_TEST = "TestSRCI04NativeRestoredOperatorFixture"
SRCI04_INITIALIZER_CHILD = "RestoredThroughFULL"
SRCI04_INITIALIZER_IDENTITY = f"{SRCI04_INITIALIZER_TEST}/{SRCI04_INITIALIZER_CHILD}"
SRCI04_PUBLIC_SUITE = "srci04-signed-public"
SRCI04_PUBLIC_TEST = "TestSRCI04NativePublicRoleCases"
SRCI04_PUBLIC_IDENTITY = f"{SRCI04_PUBLIC_TEST}/{SRCI04_INITIALIZER_CHILD}"
SRCI04_PUBLIC_PROGRESS_PHASES = (
    "base-given", "full-restored", "recipient-ready", "tools-verified",
    "refusal-ack", "refusal-receipt", "reads-ack", "reads-receipt", "controls-ack", "controls-receipt",
)
SRCI04_REFUSAL_CASE = "IAM-ROL-GET-SRCI04-OLD-ID-REFUSED"
SRCI08_CONTROLS_CASE = "IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID"
SRCI04_PUBLIC_COLLECTIONS = {
    "refusal": "5412d1d808c241e786e42c2b9c2be46c88ec8a28c06dc736670d563efdec15fa",
    "followup": "ac1de8c690de4573569735adf54c5d4ac6fd78000921c7ab6b3c9443be36aa4a",
}
# All restored-operator controls are single requests, without an Operation.
# Leaf rows are name, source index, method, status, terminal assertions, pending cap.
SRCI04_PUBLIC_PHASES = (
    ("srci04-refusal", "refusal", SRCI04_REFUSAL_CASE, (
        ("srci04-grant-old-admin", 0, "POST", 403, 5, 0),
    )),
    ("srci04-reads", "followup", SRCI04_REFUSAL_CASE, (
        ("srci04-get-old-admin", 0, "GET", 404, 4, 0),
        ("srci04-get-old-viewer", 1, "GET", 400, 4, 0),
    )),
    ("srci08-controls", "followup", SRCI08_CONTROLS_CASE, (
        ("srci08-list", 2, "GET", 200, 5, 0),
        ("srci08b-viewer-refused", 3, "POST", 400, 4, 0),
        ("srci08-admin-refused", 4, "POST", 400, 4, 0),
    )),
)
RID04_REFUSAL_CASE = "new_grant_and_apply_denied;_old_G_and_GD_ACTIVE_and_no_self-restoration"
RID04_RECOVERY_CASE = "O_explicit_GrantAdmin_only_->_same_request_succeeds_with_same_delegationId"
RID04_READ_ONLY_PHASES = {
    "independent_verified_O_gateway_RevokeAdmin_materialized_before_I_grant_and_apply": (
        "BEFORE-RETIREMENT",),
    RID04_REFUSAL_CASE: ("REFUSED-APPLY-SNAPSHOT",),
    RID04_RECOVERY_CASE: (
        "RETIRED-DENIED-ACT", "RETIRED-DENIED-VERIFY", "RESTORED-GRANT-VERIFY", "RESTORED-REAPPLY"),
}
RID04_NATIVE_BOUNDARY_SOURCE = "cmd/kaname/installation_newman_retirement_test.go"
RID04_NATIVE_BOUNDARY_MARKER = "RID04_NATIVE_BOUNDARY"
RID04_NATIVE_BOUNDARY_PHASES = {
    RID04_REFUSAL_CASE: ("POST-REFUSAL-RESTORE",),
    RID04_RECOVERY_CASE: ("POST-REFUSAL-RESTORE", "RESTORED-REAPPLY"),
}
RID03_ANONYMOUS_CASE = "allowed_anonymous_system-class_succeeds;_authenticated_refused"
RID03_ROLE_CASE = "out-of-axis_role_denial_and_same-subject_legal_role_twin"
RID03_TARGET_CASE = "out-of-axis_target_denial_and_same-subject_legal_target_twin"
RID03_SUBJECT_CASE = "out-of-axis_subject_type_denial_and_same-target_legal_subject_twin"
RID03_ANONYMOUS_SOURCE = "cmd/kaname/installation_newman_delegated_grant_test.go"
RID03_ANONYMOUS_REGISTRATION_MARKER = "RID03_ANONYMOUS_REGISTRATION"
RID_LIFECYCLE_OPERATION_FAILURE_MARKER = "RID_LIFECYCLE_OPERATION_FAILURE"
RID_LIFECYCLE_OPERATION_FAILURE_SOURCE = "cmd/kaname/installation_public_lifecycle_fixture_test.go"
RID05_OPERATION_DELETE_FAMILIES = ("service-account-delete", "service-account-key-revoke")
RID06_RECOVERY_CASE = "explicit_C_Create_recovery_preserves_revoked_history_and_new_issuer_grant_works"
RID06_RECOVERY_LEAVES = frozenset(f"{RID06_RECOVERY_CASE}/{mode}" for mode in ("S1", "S2"))
RID06_RECOVERY_FAMILIES = ("project-create", "service-account-create", "access-binding-create")
RID07_OPERATION_REVOKE_FAMILY = "grant-delegation-revoke"
RID05_PRIMARY_ROWS_MARKER = "RID05_PRIMARY_ROWS_FAILURE"
RID05_PRIMARY_ROWS_SOURCE = "cmd/kaname/installation_newman_whole_projection_test.go"
RID05_PRIMARY_ROWS_RELATIONS = (
    "access_binding_emitted_tuples", "access_binding_subjects", "access_binding_target_members",
    "access_bindings", "account_admission_rate_limits", "accounts", "catalog_module",
    "catalog_resource", "catalog_verb", "cluster_admin_grants", "fga_outbox", "grant_delegations",
    "group_members", "groups", "memberships", "operations", "public_read_publication",
    "relation_fact", "resource_journal", "resource_mirror", "resource_parent_edge",
    "resource_reconcile_outbox", "role_grant_orphan", "role_rule_ref", "role_rule_selectors",
    "role_selector_prune", "role_selector_verbs_pending", "role_verb", "roles",
    "service_account_oauth_clients", "service_accounts", "subject_change_outbox", "users", "other",
)
RID05_PRIMARY_ROWS_SQLSTATES = ("40001", "40P01", "55P03", "57014")
PRIMARY_ROWS_FAILURE_CLASSES = ("deadline", "canceled", "timeout", "database", "other", *RID05_PRIMARY_ROWS_SQLSTATES)
RID05_RECOVERY_READ_ONLY_MARKER = "RID05_RECOVERY_READ_ONLY"
RID05_RECOVERY_READ_ONLY_SOURCE = "cmd/kaname/installation_newman_deletion_test.go"
RID05_RECOVERY_VERIFY_MARKER = "RID05_RECOVERY_VERIFY_DIFF"
RID05_RECOVERY_VERIFY_PHASES = ("C2-NO-REVIVAL-VERIFY", "EXPLICIT-C2-RECOVERY-VERIFY")
RID05_RECOVERY_CASE = "O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance"
RID05_RECOVERY_FAILURE_PHASE_MARKER = "RID05_RECOVERY_FAILURE_PHASE"
RID05_RECOVERY_FAILURE_PHASE_SOURCE = "cmd/kaname/installation_creator_deletion_native_test.go"
RID05_RECOVERY_FAILURE_PHASES = (
    "delete-and-old-credential", "same-name-credentials", "no-revival", "explicit-delegations",
    "reapply-and-read", "recovered-act-verify", "final-grant",
)
RID05_SAME_NAME_CASE = "old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD"
RID05_SAME_NAME_PHASES = (
    "setup", "delete-creator", "old-credential-before", "create-replacement",
    "public-snapshot", "denied-issuance", "old-credential-after", "cleanup",
)
RID05_PHASE_MARKERS = {
    RID05_RECOVERY_FAILURE_PHASE_MARKER: (RID05_RECOVERY_CASE, RID05_RECOVERY_FAILURE_PHASES, "recoveryFailurePhase"),
    "RID05_SAME_NAME_FAILURE_PHASE": (RID05_SAME_NAME_CASE, RID05_SAME_NAME_PHASES, "sameNameFailurePhase"),
}
RID05_RECOVERY_FIELDS = frozenset({
    "business_audit", "deleted_audit", "delivery", "operations", "own_ceilings", "projection", "raw",
})
RID05_RECOVERY_RELATIONS = frozenset({
    "access_binding_emitted_tuples", "access_binding_target_members", "access_bindings",
    "authority_binding_epoch", "authority_policy_epoch", "fga_outbox", "operations", "other",
    "relation_fact", "resource_mirror", "resource_reconcile_outbox", "role_verb", "roles",
})
RID11_PHASE_SOURCE = "cmd/kaname/installation_input_authn_native_test.go"
RID11_MATERIALIZATION_FAILURE_MARKER = "RID11_MATERIALIZATION_FAILURE"
RID11_MATERIALIZATION_FAILURE_SOURCE = "cmd/kaname/installation_newman_midrun_test.go"
RID_BINDING_CONVERGENCE_MARKER = "RID_BINDING_CONVERGENCE"
RID_BINDING_CONVERGENCE_SOURCE = "cmd/kaname/installation_newman_install_test.go"
RID_STANDING_CREATOR_MARKER = "RID_STANDING_CREATOR"
RID_STANDING_CREATOR_SOURCE = "cmd/kaname/installation_native_fixture_test.go"
RID_FIXTURE_FAILURES = {
    RID_BINDING_CONVERGENCE_MARKER: (
        RID_BINDING_CONVERGENCE_SOURCE, 'require.FailNow(t, "native binding convergence was not confirmed")',
        "bindingConvergence", 2),
    RID_STANDING_CREATOR_MARKER: (
        RID_STANDING_CREATOR_SOURCE, 'require.FailNow(t, "native standing creator provisioning failed")',
        "standingCreator", 1),
}
RID11_INPUT_AUTHN_MATRIX_CASE = "every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair"
RID11_CREATOR_DELETION_LEAVES = frozenset(
    f"{RID11_INPUT_AUTHN_MATRIX_CASE}/deleted-creator/{mode}/ACTIVE/negative" for mode in ("S1", "S2")
)
RID11_CREATOR_PREPARATION_PHASES = (
    "identity-fixture-entered", "identity-world-prepared", "identity-before-mutation-checked",
    "identity-key-revocation-checked", "identity-delete-confirmed", "identity-pre-stop-checked",
    "identity-base-stopped",
)
CASES = {
    PUBLISHED_FULL_POSITIVE_SUITE: (PUBLISHED_FULL_POSITIVE_TEST, frozenset({PUBLISHED_FULL_POSITIVE_CHILD}), 1),
    SRCI04_INITIALIZER_SUITE: (SRCI04_INITIALIZER_TEST, frozenset({SRCI04_INITIALIZER_CHILD}), 0),
    SRCI04_PUBLIC_SUITE: (SRCI04_PUBLIC_TEST, frozenset({SRCI04_INITIALIZER_CHILD}), 3),
    CATALOG_PUBLICATION_SUITE: (CATALOG_PUBLICATION_TEST, frozenset({
        "anonymous", "non-operator", "invalid-document", "revision-collision", "type-ownership-collision",
        "foreign-type-ownership-collision", "protected-selector-authoring",
    }), 0),
    'registry-installation-rid11': ('TestRID_11_InputAuthnAuthorityBackend', frozenset({
        RID11_INPUT_AUTHN_MATRIX_CASE,
        'exact_exit_stage_field_pair_completedPairs;_no_bootstrap_I_fallback_or_self-provision',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes',
        'real_structured_stdout_stderr_and_absence_of_raw_or_JSON-escaped_credential_key_token_values',
    }), 128),
    'registry-installation-rid12': ('TestRID_12_ClosedShapeAndBounds', frozenset({
        'absent_and_empty_GD_field_normal_full_seed_success_zero_GD',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes',
        'UNSPECIFIED_unknown_enum_iam_module_role_type_rejected_exact_fields',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs',
        'single-bad-field-only_repair_twins;_array_reorder_idempotence',
    }), 65),
    'registry-installation-rid03': ('TestRID_03_DelegatedGrantAndIssuerBounds', frozenset({
        'explicit_account_registration_writer_authority,_missing/revoked/wildcard_refusals_and_lawful_twins',
        'real_production_listener_grant_Operation_Get_ACTIVE_with_installation_delegationId',
        RID03_ROLE_CASE,
        RID03_TARGET_CASE,
        RID03_SUBJECT_CASE,
        'I_Create_denied_without_Operation;_caller-only_C_twin_succeeds',
        RID03_ANONYMOUS_CASE,
    }), 44),
    'registry-installation-rid05': ('TestRID_05_CreatorDeletionAndNewID', frozenset({
        'normal_full_key_revoke_and_reference_census;_Delete_and_Get_NOT_FOUND',
        'old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD',
        'active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete',
        'O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance',
    }), 30),
    'registry-installation-rid06': ('TestRID_06_RevokeDuringApply', frozenset({
        'apply_at_real_before-pair_barrier;_O_commits_revoke_before_release',
        'overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero',
        'no-revoke_overlap_twin_preserves_original_ID',
        RID06_RECOVERY_CASE,
    }), 30),
    "registry-installation-rid01": ("TestRID_01_CleanInstallAndRenewal", frozenset({
        "real_standalone_F0_->_verified_O_->_standing_C_->_full_serve_delivery",
        "exact_creator_and_axes;_C_I_A_distinct;_I_not_admin",
        "actual_token_expiry_renewal_with_same_live_key_and_unchanged_IDs_createdAt_counts",
        "expired_standing_key_refusal_and_valid-time-only_twin",
        "pace1_and_pace5_large_repeated_concurrent_authentication_and_cancellation",
    }), 8),
    "registry-installation-rid02": ("TestRID_02_ConcurrentAndRepeat", frozenset({
        "axis_reorder_sequential_repeat_preserves_IDs_and_createdAt",
        "two_real_absent-pair_arrivals_->_one_GD_and_two_successful_Operations",
        "raw_Any_metadata_index_and_response_identities_agree_on_both_Operations",
        "stop_before_writer_before_commit_after_commit_before_terminal;_primary_recovery",
        "cancellation_and_reconciler_overlap_preserve_terminal_refusal",
    }), 4),
    "registry-installation-rid04": ("TestRID_04_CreatorRetirement", frozenset(RID04_READ_ONLY_PHASES), 14),
    "registry-installation-rid08": ("TestRID_08_SnapshotPagesAndFutureAccount", frozenset({
        "same_verified_O_initial_A_plus_normal_B_T;_actual_admission1+2_of3/hour",
        "actual_window_expiry_then_same_O_creates_D_only_after_frozen_N3_pageSize2_snapshot",
        "first_run_N3_includes_system-tenant_excludes_canonical_SYS_and_D;_repeat_N4_stable_IDs",
        "full_pages_compared_to_canonical_primary_census",
        "actual_empty_census_success;_second-page_BeginTx_unknown_fault_INTERNAL_before_Operations",
        "fault-only_removed_twin_and_retry_converge_without_duplicates",
    }), 6),
    "registry-installation-rid10": ("TestRID_10_MidRunFaultAndRetirement", frozenset({
        "first_pair_committed_observed;_unknown_Writer_BeginTx_only_after_normal_second_Operation_Create",
        "second_Operation_done_INTERNAL_internal_error;_first_kept;_no_later_pairs",
        "independent_O_RevokeAdmin_at_same_boundary;_denial_before_next_Operation",
        "remove_only_fault_or_restore_only_admin;_retry_N_stable_first_ID;_no-fault_twins",
    }), 6),
    'registry-installation-rid07': ('TestRID_07_ExistingPairConflict', frozenset({
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION',
        'each_failure_preserves_complete_pair_and_grants_without_update_or_revoke',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match',
    }), 32),
    'registry-installation-rid09': ('TestRID_09_WholeDeliveryPreflight', frozenset({
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate',
        'every_invalid_axis_preserves_catalog_roles_own_seed_SA_groups_joins_grants_GD_snapshots',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair',
    }), 32),
}
RID02_NESTED = frozenset(
    name + "/" + mode for name in (
        "axis_reorder_sequential_repeat_preserves_IDs_and_createdAt",
        "two_real_absent-pair_arrivals_->_one_GD_and_two_successful_Operations",
        "raw_Any_metadata_index_and_response_identities_agree_on_both_Operations",
    ) for mode in ("S1", "S2")
)
# Все шесть вложенных узлов обязательны в полном RID10.
RID10_NESTED = frozenset({
    "first_pair_committed_observed;_unknown_Writer_BeginTx_only_after_normal_second_Operation_Create/fault",
    "independent_O_RevokeAdmin_at_same_boundary;_denial_before_next_Operation/retirement",
    "remove_only_fault_or_restore_only_admin;_retry_N_stable_first_ID;_no-fault_twins/fault-independent-twin",
    "remove_only_fault_or_restore_only_admin;_retry_N_stable_first_ID;_no-fault_twins/fault-independent-twin/fault-lawful-twin",
    "remove_only_fault_or_restore_only_admin;_retry_N_stable_first_ID;_no-fault_twins/retirement-independent-twin",
    "remove_only_fault_or_restore_only_admin;_retry_N_stable_first_ID;_no-fault_twins/retirement-independent-twin/retirement-lawful-twin",
})
RID07_NEWMAN_SOURCE = "cmd/kaname/installation_newman_conflict_test.go"
RID07_NEWMAN_PHASE_MARKER = "RID07_NEWMAN_PHASE"
RID07_CATALOG_ONLY_SOURCE = "cmd/kaname/installation_public_lifecycle_fixture_test.go"
RID10_SNAPSHOT_SOURCE = "cmd/kaname/installation_newman_midrun_test.go"
RID10_PHASE_MARKER = "RID10_PHASE"
RID12_NEWMAN_SOURCE = "cmd/kaname/installation_newman_closed_shape_test.go"
RID12_NEWMAN_PHASE_MARKER = "RID12_NEWMAN_PHASE"

# Полные матрицы существующих фикстур: slash в t.Run не создаёт промежуточных узлов.
RID_MATRIX_NESTED = {
    'TestRID_11_InputAuthnAuthorityBackend': frozenset({
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-missing/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-missing/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-missing/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-missing/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-unreadable/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-unreadable/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-unreadable/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/credential-unreadable/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/deleted-creator/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/deleted-creator/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/deleted-creator/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/deleted-creator/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/revoked-key/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/revoked-key/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/revoked-key/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/revoked-key/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/bad-signature/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/bad-signature/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/bad-signature/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/bad-signature/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/authority/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/authority/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/authority/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/authority/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/backend/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/backend/S1/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/backend/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/backend/S2/ACTIVE/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/account/S1/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/census/S2/absent/negative',
        'every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/census/S2/ACTIVE/negative',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-missing/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-missing/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-missing/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-missing/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-unreadable/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-unreadable/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-unreadable/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/credential-unreadable/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/deleted-creator/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/deleted-creator/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/deleted-creator/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/deleted-creator/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/revoked-key/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/revoked-key/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/revoked-key/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/revoked-key/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/bad-signature/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/bad-signature/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/bad-signature/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/bad-signature/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/authority/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/authority/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/authority/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/authority/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/backend/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/backend/S1/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/backend/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/backend/S2/ACTIVE/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/account/S1/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/census/S2/absent/lawful-control',
        'each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/census/S2/ACTIVE/lawful-control',
    }),
    'TestRID_12_ClosedShapeAndBounds': frozenset({
        'absent_and_empty_GD_field_normal_full_seed_success_zero_GD/absent/no-GD',
        'absent_and_empty_GD_field_normal_full_seed_success_zero_GD/empty/no-GD',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/unknown-field/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/empty-roleIds/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/duplicate-roleIds/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/empty-targetTypes/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/duplicate-targetTypes/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/empty-subjectTypes/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/duplicate-subjectTypes/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/roles17/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/types17/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/subjects5/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/subject-unspecified/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/subject-unknown/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/iam-role/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/iam-type/negative',
        'unknown_field_each_empty_or_duplicate_axis_and17roles17types5subjects_rejected_before_all_writes/iam-module/negative',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/unknown-field/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/empty-roleIds/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/duplicate-roleIds/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/empty-targetTypes/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/duplicate-targetTypes/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/empty-subjectTypes/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/duplicate-subjectTypes/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/roles17/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/types17/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/subjects5/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/subject-unspecified/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/subject-unknown/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/iam-role/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/iam-type/lawful-twin',
        'all17_lawful_catalog_types_and_roles_retained;_legal16/16/4_N_pairs/iam-module/lawful-twin',
    }),
    'TestRID_03_DelegatedGrantAndIssuerBounds': frozenset({
        'real_production_listener_grant_Operation_Get_ACTIVE_with_installation_delegationId/S1',
        'real_production_listener_grant_Operation_Get_ACTIVE_with_installation_delegationId/S2',
        f'{RID03_ROLE_CASE}/S1',
        f'{RID03_ROLE_CASE}/S2',
        f'{RID03_TARGET_CASE}/S1',
        f'{RID03_TARGET_CASE}/S2',
        f'{RID03_SUBJECT_CASE}/S1',
        f'{RID03_SUBJECT_CASE}/S2',
        'I_Create_denied_without_Operation;_caller-only_C_twin_succeeds/S1',
        'I_Create_denied_without_Operation;_caller-only_C_twin_succeeds/S2',
        f'{RID03_ANONYMOUS_CASE}/S1',
        f'{RID03_ANONYMOUS_CASE}/S2',
    }),
    'TestRID_05_CreatorDeletionAndNewID': frozenset({
        'normal_full_key_revoke_and_reference_census;_Delete_and_Get_NOT_FOUND/S1',
        'normal_full_key_revoke_and_reference_census;_Delete_and_Get_NOT_FOUND/S2',
        'old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD/S1',
        'old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD/S2',
        'active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S1',
        'active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S2',
        'O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance/S1',
        'O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance/S2',
    }),
    'TestRID_06_RevokeDuringApply': frozenset({
        'apply_at_real_before-pair_barrier;_O_commits_revoke_before_release/S1',
        'apply_at_real_before-pair_barrier;_O_commits_revoke_before_release/S2',
        'overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero/S1',
        'overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero/S2',
        'no-revoke_overlap_twin_preserves_original_ID/S1',
        'no-revoke_overlap_twin_preserves_original_ID/S2',
        *RID06_RECOVERY_LEAVES,
    }),
    "TestRID_08_SnapshotPagesAndFutureAccount": frozenset({
        "actual_empty_census_success;_second-page_BeginTx_unknown_fault_INTERNAL_before_Operations/normal-delete-real-empty",
        "actual_empty_census_success;_second-page_BeginTx_unknown_fault_INTERNAL_before_Operations/real-second-page-fault-twin-retry",
    }),
    'TestRID_07_ExistingPairConflict': frozenset({
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/role/S1',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/role/S2',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/target/S1',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/target/S2',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/subject/S1',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/subject/S2',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/creator/S1',
        'independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/creator/S2',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/role/S1',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/role/S2',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/target/S1',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/target/S2',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/subject/S1',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/subject/S2',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/creator/S1',
        'one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/creator/S2',
    }),
    'TestRID_09_WholeDeliveryPreflight': frozenset({
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/roleIds/M1-M2/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/targetTypes/M1-M2/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/subjectTypes/M1-M2/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/delegate/M1-M2/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/roleIds/M2-M1/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/targetTypes/M2-M1/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/subjectTypes/M2-M1/negative',
        'complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate/delegate/M2-M1/negative',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/roleIds/M1-M2/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/targetTypes/M1-M2/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/subjectTypes/M1-M2/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/delegate/M1-M2/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/roleIds/M2-M1/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/targetTypes/M2-M1/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/subjectTypes/M2-M1/lawful-twin',
        'single-field_legal_twin_writes_both_full_manifests_and_every_N_pair/delegate/M2-M1/lawful-twin',
    }),
}

# Исходный бюджет полного нативного теста сохраняется.
TEST_SECONDS = 1200
OUTER_SECONDS = 1320
NATIVE_EXTRA_SECONDS = {
    # RID-08 подтверждает час допуска по реальным часам.
    "registry-installation-rid08": 3600,
    # Исходный предел RID-12 остаётся общим для полной проверки и каждой группы.
    "registry-installation-rid12": 900,
}
TIMED_NATIVE_DIAGNOSTICS = ("registry-installation-rid05", "registry-installation-rid09", "registry-installation-rid11", "registry-installation-rid12")

# Each entry owns complete Go predicates and all of their public phases.
# Each matrix job verifies the partition against the complete source collection.
NATIVE_PARTITIONS = {
    "registry-installation-rid03": {
        "registration": ((
            "explicit_account_registration_writer_authority,_missing/revoked/wildcard_refusals_and_lawful_twins",
            "real_production_listener_grant_Operation_Get_ACTIVE_with_installation_delegationId",
        ), r"S[12]-GRANT-(?:ACT|VERIFY)", 4),
        "delegation-role": ((RID03_ROLE_CASE,), r"S[12]-ROLE-(?:DENIED|TWIN)-(?:ACT|VERIFY)", 8),
        "delegation-target": ((RID03_TARGET_CASE,), r"S[12]-TARGET-(?:DENIED|TWIN)-(?:ACT|VERIFY)", 8),
        "delegation-subject": ((RID03_SUBJECT_CASE,), r"S[12]-SUBJECT-(?:DENIED|TWIN)-(?:ACT|VERIFY)", 8),
        "issuers": (("I_Create_denied_without_Operation;_caller-only_C_twin_succeeds", RID03_ANONYMOUS_CASE),
                    r"S[12]-(?:ISSUER-GD-DENIED|CREATOR-GD-TWIN|AUTHENTICATED-DENIED|ANONYMOUS-TWIN)-(?:ACT|VERIFY)", 16),
    },
    "registry-installation-rid05": {
        "retirement": ((
            "normal_full_key_revoke_and_reference_census;_Delete_and_Get_NOT_FOUND",
            "old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD",
        ), r"S[12]-(?:KEYS-AND-REFERENCES-CLEAN|DELETED-C-SNAPSHOT|OLD-C-TOKEN-REFUSED|"
           r"DELETED-C-GRANT-(?:ACT|VERIFY)|SAME-NAME-C2-SNAPSHOT)", 12),
        "recovery": ((
            "active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete",
            "O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance",
        ), r"S[12]-(?:(?:ACTIVE-DELEGATE-DELETE|REVOKE-ONLY-DELETE-TWIN|C2-NO-REVIVAL|"
           r"EXPLICIT-C2-RECOVERY)-(?:ACT|VERIFY)|RECOVERY-REAPPLY)", 18),
    },
    "registry-installation-rid07": {
        "conflict": ((
            "independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION",
            "each_failure_preserves_complete_pair_and_grants_without_update_or_revoke",
        ), r"(?:ROLEIDS|TARGETTYPES|SUBJECTTYPES|DELEGATEDBY)-S[12]-NEGATIVE-(?:BEFORE|AFTER)", 16),
        "exact": (("one-axis-only_twin_for_each_conflict_is_idempotent_exact_match",),
                  r"(?:ROLEIDS|TARGETTYPES|SUBJECTTYPES|DELEGATEDBY)-S[12]-TWIN-(?:BEFORE|AFTER)", 16),
    },
    "registry-installation-rid09": {
        "negative": ((
            "complete_M1_M2_fresh_worlds_both_orders_for_foreign_role_target_subject_delegate",
            "every_invalid_axis_preserves_catalog_roles_own_seed_SA_groups_joins_grants_GD_snapshots",
        ), r"(?:ROLEIDS|TARGETTYPES|SUBJECTTYPES|DELEGATE)-(?:M1-M2|M2-M1)-NEGATIVE-(?:BEFORE|AFTER)", 16),
        "lawful": (("single-field_legal_twin_writes_both_full_manifests_and_every_N_pair",),
                   r"(?:ROLEIDS|TARGETTYPES|SUBJECTTYPES|DELEGATE)-(?:M1-M2|M2-M1)-TWIN-(?:BEFORE|AFTER)", 16),
    },
}


class Rejected(Exception):
    pass


def need(value):
    if not value:
        raise Rejected()


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=True, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def tree_sha(root):
    # Каноническая внешняя фиксация rid-tool-tree-v1 до первого запуска Node.
    root = root.resolve(strict=True)
    records, files, total = [], 0, 0

    def safe(value):
        need(0 < len(value) <= 4096 and all(32 <= ord(c) <= 126 for c in value))

    def visit(directory, depth):
        nonlocal files, total
        need(depth <= 128)
        for path in directory.iterdir():
            need(len(records) < 32768)
            rel = path.relative_to(root).as_posix()
            safe(rel)
            st = path.lstat()
            mode = format(stat.S_IMODE(st.st_mode) & 0o777, "03o")
            if path.is_symlink():
                value = path.resolve(strict=True).relative_to(root).as_posix()
                safe(value)
                kind = "S"
            elif stat.S_ISDIR(st.st_mode):
                kind, value = "D", "-"
            else:
                need(stat.S_ISREG(st.st_mode) and st.st_size <= 32 * 1048576)
                files += 1
                total += st.st_size
                need(total <= 256 * 1048576)
                kind, value = "F", sha(path)
                need(path.stat().st_size == st.st_size)
            records.append(f"{kind}\t{rel}\t{mode}\t{value}\n")
            if kind == "D":
                visit(path, depth + 1)
    visit(root, 0)
    need(files > 0)
    return hashlib.sha256("".join(sorted(records)).encode("ascii")).hexdigest()


def command(argv, env, log, cwd=ROOT, timeout=900):
    # Вывод компилятора, Docker и теста всегда остаётся в закрытом каталоге.
    with log.open("xb") as stream:
        child = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stream,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return child.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=10)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=10)
            raise


def docker(argv, env):
    result = subprocess.run(["docker", *argv], env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=45, check=False)
    need(result.returncode == 0)
    return result.stdout.decode("utf-8").splitlines()


def descendants():
    # subreaper удерживает осиротевших потомков, включая отдельные setsid-группы.
    rows = {}
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = path.read_text().rsplit(")", 1)[1].split()
            rows[int(path.parent.name)] = (int(fields[1]), fields[19], fields[0])
        except (FileNotFoundError, ProcessLookupError):
            continue
    owned = {os.getpid()}
    while True:
        found = {pid for pid, (ppid, _, _) in rows.items() if ppid in owned}
        if found <= owned:
            break
        owned |= found
    return {pid: rows[pid] for pid in owned if pid != os.getpid()}


def cleanup(evidence, env, before, root_test):
    result = {"ok": False, "processesRemaining": 0, "forcedProcesses": 0,
              "containers": 0, "volumes": 0, "containersRemaining": 0,
              "volumesRemaining": 0, "fallbackContainers": 0}
    initial = descendants()
    result["forcedProcesses"] = sum(row[2] != "Z" for row in initial.values())
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid, (_, start, state) in descendants().items():
            if state != "Z":
                try:
                    # Владение и время рождения сверяются непосредственно перед сигналом.
                    if descendants().get(pid, (None, None, None))[1] == start:
                        os.kill(pid, sig)
                except ProcessLookupError:
                    pass
        until = time.monotonic() + 5
        while time.monotonic() < until:
            try:
                while os.waitpid(-1, os.WNOHANG)[0]:
                    pass
            except ChildProcessError:
                pass
            if not descendants():
                break
            time.sleep(0.1)
    result["processesRemaining"] = len(descendants())
    # Без начального снимка Docker никакое удаление не разрешено.
    need(before is not None)
    ownerships = sorted(evidence.glob("*/pg-ownership.json"))
    need(ownerships)
    exact_identity = {
        SRCI04_INITIALIZER_TEST: SRCI04_INITIALIZER_IDENTITY,
        SRCI04_PUBLIC_TEST: SRCI04_PUBLIC_IDENTITY,
        PUBLISHED_FULL_POSITIVE_TEST: PUBLISHED_FULL_POSITIVE_IDENTITY,
    }.get(root_test)
    if exact_identity is not None:
        need(len(ownerships) == 1)
    containers, volumes, mounts_by_container = set(), set(), {}
    natural = True

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result

    def read_receipt(path):
        need(path.is_file() and not path.is_symlink() and not path.parent.is_symlink())
        value = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
        need(type(value) is dict)
        return value

    def mount_ids(mounts):
        need(type(mounts) is list and mounts)
        found = set()
        for mount in mounts:
            need(type(mount) is dict and mount.get("Type") == "volume")
            name, destination = mount.get("Name"), mount.get("Destination")
            need(isinstance(name, str) and re.fullmatch(r"[a-f0-9]{64}", name))
            need(destination == "/var/lib/postgresql/data")
            need((name, destination) not in found and name not in before["volumes"])
            found.add((name, destination))
        return found

    # Сначала проверяем ВСЮ ведомость владения. Без неё удаление запрещено.
    # Отсутствующий terminal после аварии допускает только scoped cleanup, никогда PASS.
    for path in ownerships:
        identity = read_receipt(path.parent / "test-identity.json")
        name = identity.get("testIdentity")
        need(set(identity) == {"testIdentity"} and isinstance(name, str) and
             (name.startswith(root_test + "/") or
              root_test == CATALOG_PUBLICATION_TEST and name == root_test))
        if exact_identity is not None:
            need(name == exact_identity)
        need(path.parent.name == "case-" + hashlib.sha256(name.encode()).hexdigest())
        owned = read_receipt(path)
        need(set(owned) == {"containerId", "mounts"})
        cid = owned["containerId"]
        need(isinstance(cid, str) and re.fullmatch(r"[a-f0-9]{64}", cid))
        need(cid not in before["containers"] and cid not in containers)
        expected_mounts = mount_ids(owned["mounts"])
        need(not (volumes & {name for name, _ in expected_mounts}))
        containers.add(cid)
        volumes.update(name for name, _ in expected_mounts)
        mounts_by_container[cid] = expected_mounts
        def optional_receipt(name):
            receipt_path = path.parent / name
            # Повреждённый существующий файл (включая dangling symlink) не является отсутствующим.
            if not receipt_path.exists() and not receipt_path.is_symlink():
                return None
            return read_receipt(receipt_path)

        pg = optional_receipt("pg-cleanup.json")
        mail = optional_receipt("mailbox-cleanup.json")
        process = optional_receipt("mailbox-process.json")
        if pg is not None:
            need(set(pg) == {"containerId", "terminateSucceeded"} and pg["containerId"] == cid)
            need(type(pg["terminateSucceeded"]) is bool)
        if mail is not None:
            need(set(mail) == {"pid", "forced", "exited"} and type(mail["pid"]) is int and mail["pid"] > 0)
            need(type(mail["forced"]) is bool and type(mail["exited"]) is bool)
        if process is not None:
            need(set(process) == {"name", "pid"} and process["name"] == "mailbox")
            need(type(process["pid"]) is int and process["pid"] > 0)
        if mail is not None and process is not None:
            need(process["pid"] == mail["pid"])
        # PID из квитанции не используется для сигналов: выше действует проверка потомков/starttime.
        natural &= bool(pg is not None and mail is not None and process is not None and
                        pg["terminateSucceeded"] and mail["exited"] and not mail["forced"])
    current = set(docker(["ps", "-aq", "--no-trunc"], env))
    for cid in sorted(containers & current):
        inspected = json.loads("\n".join(docker(["inspect", "--type=container", cid], env)))
        need(type(inspected) is list and len(inspected) == 1 and inspected[0].get("Id") == cid)
        need(mount_ids(inspected[0].get("Mounts")) == mounts_by_container[cid])
    current_volumes = set(docker(["volume", "ls", "-q"], env))
    for volume in sorted(volumes & current_volumes):
        # Даже новый том нельзя удалить, если его уже использует чужой контейнер.
        users = set(docker(["ps", "-aq", "--no-trunc", "--filter", "volume=" + volume], env))
        need(users <= containers)
    for cid in sorted(containers & current):
        result["fallbackContainers"] += 1
        # Без -v: Docker не получает права неявно удалить неучтённый том.
        docker(["rm", "-f", cid], env)
    for volume in sorted(volumes & set(docker(["volume", "ls", "-q"], env))):
        need(not docker(["ps", "-aq", "--no-trunc", "--filter", "volume=" + volume], env))
        docker(["volume", "rm", volume], env)
    result.update(containers=len(containers), volumes=len(volumes),
                  containersRemaining=len(containers & set(docker(["ps", "-aq", "--no-trunc"], env))),
                  volumesRemaining=len(volumes & set(docker(["volume", "ls", "-q"], env))))
    result["ok"] = bool(natural and not any(result[key] for key in
        ("processesRemaining", "forcedProcesses", "containersRemaining", "volumesRemaining", "fallbackContainers")))
    return result


# Только публичные исходники существующих native fixture/bridge, не пути из Output.
ASSERTION_FILES = (
    "cmd/kaname/catalog_publication_native_integration_test.go",
    "cmd/kaname/installation_delegated_grant_native_test.go",
    "cmd/kaname/installation_registration_writer_fixture_test.go",
    RID03_ANONYMOUS_SOURCE,
    "cmd/kaname/installation_newman_delegated_delta_test.go",
    "cmd/kaname/installation_newman_delegated_evidence_test.go",
    "cmd/kaname/installation_newman_delegated_observation_test.go",
    "cmd/kaname/installation_native_fixture_test.go",
    "cmd/kaname/installation_srci04_native_fixture_test.go",
    "cmd/kaname/installation_srci04_newman_public_roles_test.go",
    "cmd/kaname/installation_srci04_operations_witness_test.go",
    "cmd/kaname/installation_srci04_recipient_test.go",
    "cmd/kaname/ceremony_world_integration_test.go",
    "cmd/kaname/installation_native_protected_base_test.go",
    "cmd/kaname/installation_native_concurrency_test.go",
    "cmd/kaname/installation_repeat_draft_test.go",
    "cmd/kaname/installation_newman_repeat_test.go",
    "cmd/kaname/installation_crash_recovery_test.go",
    "cmd/kaname/installation_cancel_reconcile_test.go",
    "cmd/kaname/installation_recovery_public_test.go",
    "cmd/kaname/installation_pair_barrier_test.go",
    "cmd/kaname/installation_operation_observation_test.go",
    "cmd/kaname/installation_creator_deletion_native_test.go",
    "cmd/kaname/installation_newman_deletion_test.go",
    "cmd/kaname/installation_newman_deletion_wire_test.go",
    "cmd/kaname/installation_newman_deletion_delta_test.go",
    "cmd/kaname/installation_native_baseline_test.go",
    "cmd/kaname/installation_native_stock_premise_test.go",
    "cmd/kaname/installation_public_lifecycle_fixture_test.go",
    "cmd/kaname/installation_native_renewal_test.go",
    "cmd/kaname/installation_newman_install_test.go",
    "cmd/kaname/installation_creator_retirement_native_test.go",
    "cmd/kaname/installation_newman_retirement_test.go",
    "cmd/kaname/installation_newman_bridge_test.go",
    "cmd/kaname/installation_owned_child_driver_test.go",
    "cmd/kaname/installation_rid_integration_test.go",
    "cmd/kaname/installation_revoke_full_startup_test.go",
    "cmd/kaname/installation_full_startup_child_test.go",
    "cmd/kaname/installation_newman_revoke_test.go",
    "cmd/kaname/installation_newman_revoke_delta_test.go",
    "cmd/kaname/installation_revoke_failed_startup_test.go",
    "cmd/kaname/installation_pair_conflict_native_test.go",
    "cmd/kaname/installation_newman_conflict_test.go",
    "cmd/kaname/installation_snapshot_admission_test.go",
    "cmd/kaname/installation_snapshot_native_test.go",
    "cmd/kaname/installation_newman_primary_test.go",
    "cmd/kaname/installation_snapshot_public_test.go",
    "cmd/kaname/installation_snapshot_runtime_test.go",
    "cmd/kaname/installation_whole_delivery_native_test.go",
    "cmd/kaname/installation_newman_whole_projection_test.go",
    "cmd/kaname/installation_whole_delivery_snapshot_test.go",
    "cmd/kaname/installation_newman_whole_phase_test.go",
    "cmd/kaname/installation_midrun_runtime_test.go",
    RID11_MATERIALIZATION_FAILURE_SOURCE,
    "cmd/kaname/installation_input_authn_native_test.go",
    "cmd/kaname/installation_input_authn_child_test.go",
    "cmd/kaname/installation_newman_input_authn_test.go",
    "cmd/kaname/installation_newman_input_authn_admission_test.go",
    "cmd/kaname/installation_newman_input_authn_restore_test.go",
    "cmd/kaname/installation_newman_input_authn_binding_restore_test.go",
    "cmd/kaname/installation_snapshot_child_test.go",
    "cmd/kaname/installation_closed_shape_start_test.go",
    "cmd/kaname/installation_closed_shape_native_test.go",
    "cmd/kaname/installation_closed_shape_public_test.go",
    "cmd/kaname/installation_newman_closed_shape_test.go",
    "internal/testsupport/installruntime/stand.go",
)


class NativeFailureMarkers:
    """Распознаёт только форму закрытого вывода; текст сообщений не сохраняется."""

    def __init__(self, seconds):
        hours, rest = divmod(seconds, 3600)
        minutes, seconds = divmod(rest, 60)
        duration = (f"{hours}h{minutes}m{seconds}s" if hours else
                    f"{minutes}m{seconds}s" if minutes else f"{seconds}s")
        self.timeout_header = f"panic: test timed out after {duration}\n"
        self.timeout = False
        self.alarm = False
        self.panic = False
        self.ambiguous = False

    def observe(self, output):
        # Не склеиваем фрагменты и не выводим ни сообщение panic, ни стек.
        if not isinstance(output, str):
            self.ambiguous = True
            return
        if output.count("\n") != 1 or not output.endswith("\n"):
            self.ambiguous = True
            return
        if output == self.timeout_header:
            self.timeout = True
        elif output.startswith("panic: test timed out after "):
            self.ambiguous = True
        elif re.fullmatch(r"panic: [^\r\n]+\n", output):
            self.panic = True
        elif output == "testing.(*M).startAlarm.func1()\n" and self.timeout:
            self.alarm = True

    def verdict(self, scan_status, site):
        # Это классификация наблюдённых маркеров, не доказательство первопричины.
        if scan_status != "complete":
            return {"kind": "unknown", "reason": "incomplete-scan"}
        if self.ambiguous or (self.timeout and self.panic):
            return {"kind": "unknown", "reason": "ambiguous-output"}
        if self.timeout:
            if self.alarm:
                return {"kind": "go-timeout", "reason": "configured-deadline-and-alarm"}
            return {"kind": "unknown", "reason": "timeout-without-alarm"}
        if self.panic:
            return {"kind": "panic", "reason": "panic-header"}
        if site.get("status") == "matched":
            return {"kind": "assertion", "reason": "allowlisted-error-trace"}
        return {"kind": "unknown", "reason": "no-recognized-marker"}


# Закрытая проекция RID03: ни значения столбцов, ни произвольные строки не сохраняются.
RID03_OPERATION_COLUMNS = frozenset({
    "id", "description", "created_at", "created_by", "principal_type", "principal_id",
    "principal_display_name", "modified_at", "done", "metadata_type", "metadata_data",
    "resource_id", "error_code", "error_message", "error_details", "response_type",
    "response_data", "account_id", "other",
})
RID03_OPERATION_MARKER_LIMIT = 16


RID03_READ_ONLY_FIELDS = frozenset({
    "business_audit", "projection", "delivery", "own_ceilings", "operations", "raw",
})
RID03_CASE_IDS = frozenset(
    f"registry-installation-rid03-{mode}-{category}-{phase}"
    for mode in ("S1", "S2")
    for category in ("GRANT", "ROLE-DENIED", "ROLE-TWIN", "TARGET-DENIED", "TARGET-TWIN",
                     "SUBJECT-DENIED", "SUBJECT-TWIN", "ISSUER-GD-DENIED", "CREATOR-GD-TWIN",
                     "AUTHENTICATED-DENIED", "ANONYMOUS-TWIN")
    for phase in ("ACT", "VERIFY")
)
DIFF_MARKER_SOURCES = {
    "RID03_READ_ONLY_DIFF": "cmd/kaname/installation_newman_delegated_grant_test.go",
    "RID04_READ_ONLY_DIFF": "cmd/kaname/installation_newman_retirement_test.go",
    "RID05_OLD_OPERATION_DIFF": "cmd/kaname/installation_newman_deletion_delta_test.go",
}


def native_diff_json(output, line_limit, marker, source):
    # Маркер обязан быть одной полной строкой штатного t.Logf из известного файла.
    if not isinstance(output, str) or len(output) > 2048:
        return None
    match = re.fullmatch(
        r"[ \t]+(?:" + re.escape(str(ROOT / "cmd/kaname") + "/") + r")?" +
        re.escape(Path(source).name) + r":([1-9][0-9]{0,6}): " + marker + r" ([^\r\n]{1,1024})\n",
        output)
    if match is None or int(match[1]) > line_limit:
        return None

    def unique_fields(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate field")
            value[key] = item
        return value

    try:
        value = json.loads(match[2], object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return None
    return value


def read_only_diff(output, line_limit, marker, label, allowed):
    value = native_diff_json(output, line_limit, marker, DIFF_MARKER_SOURCES[marker])
    if (type(value) is not dict or set(value) != {label, "fields"}
            or type(value[label]) is not str or value[label] not in allowed
            or type(value["fields"]) is not list or not value["fields"]
            or len(value["fields"]) > len(RID03_READ_ONLY_FIELDS)
            or any(type(field) is not str or field not in RID03_READ_ONLY_FIELDS
                   for field in value["fields"])
            or value["fields"] != sorted(set(value["fields"]))):
        return None
    return value


def rid03_read_only_diff(output, line_limit):
    return read_only_diff(output, line_limit, "RID03_READ_ONLY_DIFF", "caseId", RID03_CASE_IDS)


def rid03_old_operation_diff(output, line_limit, *, marker="RID03_OLD_OPERATION_DIFF"):
    source = (DIFF_MARKER_SOURCES[marker] if marker == "RID05_OLD_OPERATION_DIFF"
              else "cmd/kaname/installation_newman_delegated_grant_test.go")
    value = native_diff_json(output, line_limit, marker, source)
    if (type(value) is not dict or set(value) != {
            "missing", "columns", "beforeDone", "afterDone", "kind"}
            or type(value["missing"]) is not bool
            or type(value["columns"]) is not list
            or len(value["columns"]) > len(RID03_OPERATION_COLUMNS)
            or any(type(column) is not str or column not in RID03_OPERATION_COLUMNS
                   for column in value["columns"])
            or value["columns"] != sorted(set(value["columns"]))
            or type(value["beforeDone"]) is not str
            or value["beforeDone"] not in ("done", "pending", "unknown")
            or type(value["afterDone"]) is not str
            or value["afterDone"] not in ("done", "pending", "unknown")
            or type(value["kind"]) is not str
            or value["kind"] not in ("service-account-key", "user-token", "other", "unknown")):
        return None
    return value


RID06_FAILED_STARTUP_MARKER = "RID06 failed-startup rejection reason="
RID06_FAILED_STARTUP_SOURCE = "cmd/kaname/installation_newman_revoke_test.go"
RID06_NATIVE_HISTORY_MARKER = "RID06_NATIVE_HISTORY_DELTA"
RID06_NATIVE_HISTORY_FIELDS = frozenset({
    "access_bindings", "access_binding_subjects", "access_binding_target_members",
    "access_binding_emitted_tuples", "grant_delegations", "binding_projection",
    "delegation_projection", "other_binding_history",
})
RID06_FAILED_STARTUP_REASONS = frozenset({
    "RID06_AFTER_OPERATIONS_BOUND",
    "RID06_AFTER_REPLAY_BOUND_OR_CARDINALITY",
    "RID06_ANCESTOR_DELEGATION_CLOSURE",
    "RID06_ANCESTOR_RESPONSE_BYTES",
    "RID06_ANCESTOR_RESPONSE_CLOSURE",
    "RID06_ANCESTOR_SUCCESS_CODE",
    "RID06_ASSERTION_BINDING_TIME_CLOSURE",
    "RID06_BEFORE_OPERATIONS_BOUND",
    "RID06_BEFORE_REPLAY_BOUND",
    "RID06_BOOKKEEPING_AFTER_COUNT",
    "RID06_BOOKKEEPING_BEFORE_COUNT",
    "RID06_BOOKKEEPING_CLOSURE",
    "RID06_DELIVERY_RAW_BUSINESS",
    "RID06_EVENT_WINDOW",
    "RID06_EXPECTED_ACCOUNT_SET",
    "RID06_EXPECTED_IDENTITY",
    "RID06_EXPECTED_SEPARATION",
    "RID06_HISTORY_CEILINGS",
    "RID06_LOG_BINDING",
    "RID06_NEW_OPERATION_CARDINALITY",
    "RID06_NEW_OPERATION_IDENTITY",
    "RID06_OLD_OPERATION_IMMUTABLE",
    "RID06_OLD_REPLAY_IMMUTABLE",
    "RID06_OPERATION_CREATED_PARSE",
    "RID06_OPERATION_METADATA_BYTES",
    "RID06_OPERATION_METADATA_CLOSURE",
    "RID06_OPERATION_TIME_WINDOW",
    "RID06_PRIMARY_BOUNDS",
    "RID06_RAW_OPERATION_COHERENCE",
    "RID06_RAW_OPERATION_IDENTITY",
    "RID06_REPLAY_EXPIRY_PARSE",
    "RID06_REPLAY_REDEMPTION_PARSE",
    "RID06_SEPARATION_STABLE",
    "RID06_TENANT_FAILURE_CLOSURE",
    "RID06_WHOLE_DELIVERY",
})


def bounded_rid_marker(output, marker, bounds):
    # Только полная строка из точного исходника; никаких значений из журнала в ключах.
    sources = {
        "RID02_OPERATION_CENSUS": "cmd/kaname/installation_native_concurrency_test.go",
        "RID02_STANDING_CREATOR": "cmd/kaname/installation_native_fixture_test.go",
        RID_BINDING_CONVERGENCE_MARKER: RID_BINDING_CONVERGENCE_SOURCE,
        RID_STANDING_CREATOR_MARKER: RID_STANDING_CREATOR_SOURCE,
        RID03_ANONYMOUS_REGISTRATION_MARKER: RID03_ANONYMOUS_SOURCE,
        RID_LIFECYCLE_OPERATION_FAILURE_MARKER: RID_LIFECYCLE_OPERATION_FAILURE_SOURCE,
        RID05_PRIMARY_ROWS_MARKER: RID05_PRIMARY_ROWS_SOURCE,
        RID05_RECOVERY_READ_ONLY_MARKER: RID05_RECOVERY_READ_ONLY_SOURCE,
        RID05_RECOVERY_VERIFY_MARKER: RID05_RECOVERY_READ_ONLY_SOURCE,
        **dict.fromkeys(RID05_PHASE_MARKERS, RID05_RECOVERY_FAILURE_PHASE_SOURCE),
        RID04_NATIVE_BOUNDARY_MARKER: RID04_NATIVE_BOUNDARY_SOURCE,
        RID07_NEWMAN_PHASE_MARKER: RID07_NEWMAN_SOURCE,
        RID11_MATERIALIZATION_FAILURE_MARKER: RID11_MATERIALIZATION_FAILURE_SOURCE,
        RID12_NEWMAN_PHASE_MARKER: RID12_NEWMAN_SOURCE,
        "RID10_SNAPSHOT": RID10_SNAPSHOT_SOURCE,
        RID10_PHASE_MARKER: RID10_SNAPSHOT_SOURCE,
        "RID_PROJECTION": "cmd/kaname/installation_newman_whole_projection_test.go",
        "RID_ROLE_DELTA": "cmd/kaname/installation_newman_whole_projection_test.go",
        RID06_FAILED_STARTUP_MARKER: RID06_FAILED_STARTUP_SOURCE,
        RID06_NATIVE_HISTORY_MARKER: RID06_FAILED_STARTUP_SOURCE,
    }
    source = sources[marker]
    if not isinstance(output, str) or len(output) > 512:
        return None
    prefix = marker if marker == RID06_FAILED_STARTUP_MARKER else marker + " "
    match = re.fullmatch(
        r"[ \t]+(?:" + re.escape(str(ROOT / "cmd/kaname") + "/") + r")?" +
        re.escape(Path(source).name) + r":([1-9][0-9]{0,6}): " + re.escape(prefix) +
        r"([^\r\n]{1,350})\n", output)
    if match is None or int(match[1]) > bounds.get(source, 0):
        return None
    if marker == RID_BINDING_CONVERGENCE_MARKER:
        number = r"(0|[1-9][0-9]{0,5})"
        census = re.fullmatch(
            r"phase=(before-fixture|rid(?:09|11)-(?:before|after-negative)) "
            r"reason=(deadline|canceled|process-exited) census=(unseen|observed)"
            r"(?: examined=" + number + r" reconciled=" + number + r" failed=" + number + r")?", match[2])
        if census is None or (census[3] == "observed") != (census[4] is not None):
            return None
        value = {"phase": census[1], "reason": census[2], "census": census[3]}
        if census[3] == "observed":
            examined, reconciled, failed = map(int, census.group(4, 5, 6))
            if reconciled + failed > examined:
                return None
            value.update(examined=examined, reconciled=reconciled, failed=failed)
        return int(match[1]), value
    if marker == RID_STANDING_CREATOR_MARKER:
        failure = re.fullmatch(
            r"stage=(service-account-create|grant-admin|sa-key-issue|other) "
            r"class=(deadline|canceled|http|operation|grpc|other) code=(0|[1-9][0-9]{0,2})", match[2])
        if failure is None:
            return None
        stage, kind, code = failure[1], failure[2], int(failure[3])
        if kind == "http" and (stage == "other" or not 100 <= code <= 599):
            return None
        if kind == "operation" and (stage == "other" or not 1 <= code <= 16):
            return None
        if kind == "grpc" and (stage != "grant-admin" or not 1 <= code <= 16):
            return None
        if kind in ("deadline", "canceled", "other") and code != 0:
            return None
        value = {"stage": stage, "class": kind}
        if code:
            value["code"] = code
        return int(match[1]), value
    if marker == RID03_ANONYMOUS_REGISTRATION_MARKER:
        registration = re.fullmatch(r"relation=(project|owner) code=([1-9]|1[0-6])", match[2])
        if registration is None:
            return None
        return int(match[1]), {"relation": registration[1], "grpcCode": int(registration[2])}
    if marker == RID_LIFECYCLE_OPERATION_FAILURE_MARKER:
        failure = re.fullmatch(
            r"family=(account-create|project-create|service-account-create|access-binding-create|grant-delegation-create|"
            + "|".join((*RID05_OPERATION_DELETE_FAMILIES, RID07_OPERATION_REVOKE_FAMILY)) + r") "
            r"code=([1-9]|1[0-6]) rollback=(true|false)", match[2])
        if failure is None or (failure[3] == "true" and failure[2] != "10"):
            return None
        return int(match[1]), {"family": failure[1], "grpcCode": int(failure[2]), "rollback": failure[3] == "true"}
    if marker == RID05_PRIMARY_ROWS_MARKER:
        failure = re.fullmatch(
            r"relation=(" + "|".join(RID05_PRIMARY_ROWS_RELATIONS) + r") "
            r"class=(" + "|".join(PRIMARY_ROWS_FAILURE_CLASSES) + r")", match[2])
        if failure is None:
            return None
        relation, category = failure.groups()
        value = {"relation": relation, "stage": "rows", "class": category}
        if category in RID05_PRIMARY_ROWS_SQLSTATES:
            value.update({"class": "database", "sqlstate": category})
        return int(match[1]), value
    if marker == RID11_MATERIALIZATION_FAILURE_MARKER:
        failure = re.fullmatch(
            r"class=(" + "|".join(PRIMARY_ROWS_FAILURE_CLASSES) + r") context=(active|deadline|canceled)", match[2])
        if failure is None:
            return None
        category, context = failure.groups()
        value = {"class": category, "context": context}
        if category in RID05_PRIMARY_ROWS_SQLSTATES:
            value.update({"class": "database", "sqlstate": category})
        return int(match[1]), value
    if marker in (RID05_RECOVERY_READ_ONLY_MARKER, RID05_RECOVERY_VERIFY_MARKER):
        diff = re.fullmatch(r"phase=([A-Z0-9-]+) fields=([a-z_,]+) tables=(-|[a-z_,]+)", match[2])
        phases = ("RECOVERY-REAPPLY",) if marker == RID05_RECOVERY_READ_ONLY_MARKER else RID05_RECOVERY_VERIFY_PHASES
        if diff is None or diff[1] not in phases:
            return None
        fields = diff[2].split(",")
        tables = [] if diff[3] == "-" else diff[3].split(",")
        if fields != sorted(set(fields)) or not set(fields) <= RID05_RECOVERY_FIELDS:
            return None
        if tables != sorted(set(tables)) or not set(tables) <= RID05_RECOVERY_RELATIONS:
            return None
        return int(match[1]), {"phase": diff[1], "fields": fields, "tables": tables}
    if marker in RID05_PHASE_MARKERS:
        phase = re.fullmatch(r"phase=([a-z-]+)", match[2])
        return (int(match[1]), phase[1]) if phase and phase[1] in RID05_PHASE_MARKERS[marker][1] else None
    if marker == RID07_NEWMAN_PHASE_MARKER:
        phase = re.fullmatch(r"phase=(before|after)", match[2])
        return (int(match[1]), phase[1]) if phase else None
    if marker == RID12_NEWMAN_PHASE_MARKER:
        phase = re.fullmatch(r"phase=(before|after-negative|after-positive|after-reorder)", match[2])
        return (int(match[1]), phase[1]) if phase else None
    if marker == RID10_PHASE_MARKER:
        phase = re.fullmatch(r"phase=(partial|recovered|twin)", match[2])
        return (int(match[1]), phase[1]) if phase else None
    if marker == RID04_NATIVE_BOUNDARY_MARKER:
        phase = match[2].removeprefix("phase=")
        if match[2] == "phase=" + phase and any(phase in phases for phases in RID04_NATIVE_BOUNDARY_PHASES.values()):
            return int(match[1]), phase
        return None
    if marker == RID06_FAILED_STARTUP_MARKER:
        return (int(match[1]), match[2]) if match[2] in RID06_FAILED_STARTUP_REASONS else None
    if marker == RID06_NATIVE_HISTORY_MARKER:
        categories = re.fullmatch(r"fields=([a-z_,]+)", match[2])
        if not categories:
            return None
        fields = categories[1].split(",")
        if fields != sorted(set(fields)) or not set(fields) <= RID06_NATIVE_HISTORY_FIELDS:
            return None
        return int(match[1]), fields
    if marker == "RID_ROLE_DELTA":
        allowed = ("health", "history", "inventory", "order", "other", "rule_states", "rules", "updated_at", "verbs")
        categories = re.fullmatch(r"fields=([a-z_,]+)", match[2])
        if categories is None:
            return None
        fields = categories[1].split(",")
        return fields if fields == sorted(set(fields)) and set(fields) <= set(allowed) else None
    if marker == "RID02_OPERATION_CENSUS":
        fields = ("matched", "scoped_pending", "scoped_terminal", "other_pending", "other_terminal")
        number = r"(0|[1-9][0-9]{0,6})"
        unavailable = re.fullmatch(r"status=unavailable matched=" + number, match[2])
        if unavailable:
            return {"status": "unavailable", "matched": int(unavailable[1])}
        value = re.fullmatch("status=complete " + " ".join(field + "=" + number for field in fields), match[2])
        return {"status": "complete", **dict(zip(fields, map(int, value.groups())))} if value else None
    if marker == "RID02_STANDING_CREATOR":
        value = re.fullmatch(r"stage=(service-account-create|grant-admin|sa-key-issue|other) "
                             r"key_guard=(active|inactive|unavailable) http_status=(0|[1-5][0-9]{2})", match[2])
        if value is None or (value[1] == "other" and value[3] != "0"):
            return None
        result = {"stage": value[1], "keyGuard": value[2]}
        if value[3] != "0":
            result["httpStatus"] = int(value[3])
        return result
    fields = (("pull_role", "public_operations", "raw_delegations", "raw_bindings", "raw_operations")
              if marker == "RID10_SNAPSHOT" else
              ("accounts", "service_accounts", "groups", "members", "roles", "bindings",
               "delegations", "catalog", "materialization"))
    value = re.fullmatch(" ".join(field + "=(true|false)" for field in fields), match[2])
    return dict(zip(fields, (item == "true" for item in value.groups()))) if value else None


def role_readiness_marker(output, source_lines):
    # Полная запись из функции фикстуры. В квитанции остаются только счётчики и закрытые классы.
    if len(output) > 400:
        return None
    number = r"(0|[1-9][0-9]{0,5})"
    marker = re.fullmatch(
        r"[ \t]+installation_whole_delivery_native_test\.go:([1-9][0-9]{0,6}): "
        r"RID_ROLE_READINESS reason=(deadline|canceled|process-exited)"
        r" verbs=(unseen|incomplete|failed|ready) refs=(unseen|incomplete|failed|ready)"
        r"(?: phase=(initial-delivery|restored-base|unspecified)"
        r"(?: examined=" + number + r" reseeded=" + number + r" failed=" + number +
        r" completed=(true|false) stage=(open|open-input|open-begin|open-enter-v2|open-enter-v3|"
        r"open-abi-mismatch|open-confirm-publication|open-context|read-rules|replace-verbs|regrain-selectors|commit)"
        r" class=(deadlock|serialization|Aborted|FailedPrecondition|InvalidArgument|Internal|"
        r"Unavailable|PermissionDenied|Canceled|DeadlineExceeded|other|invalid-fence|semantic-identity|"
        r"no-row|transaction-closed|sql-permission|sql-undefined-function|sql-undefined-table|sql-lock-unavailable|"
        r"sql-query-canceled|sql-state|sql-connection|sql-other|connection-open|result-scan|source-unconfirmed)"
        r"(?: cancel=(statement-timeout|user-request|other) context=(active|canceled|deadline)"
        r" site=(unclassified|global-coordinator|consumer-admission|protocol-row|identity-row|population-latch)"
        r"(?: blocker=(fixture|serve|other|unknown) waits=(0|[1-9][0-9]?)"
        r" transaction-age=(under-30s|30s-to-60s|60s-or-more|unknown))?)?)?)?\n", output)
    if marker is None or int(marker[1]) > source_lines:
        return None
    result = {"reason": marker[2], "verbs": marker[3], "refs": marker[4]}
    if marker[5] is not None:
        result["phase"] = marker[5]
    if marker[6] is not None:
        examined, reseeded, failed = map(int, marker.group(6, 7, 8))
        completed = marker[9] == "true"
        if (marker[3] != "failed" or failed == 0 or reseeded + failed > examined
                or (completed and reseeded + failed != examined)):
            return None
        result["verbCensus"] = {"examined": examined, "reseeded": reseeded, "failed": failed,
                               "completed": completed, "firstFailureStage": marker[10], "firstFailureClass": marker[11]}
        if marker[12] is not None:
            if marker[11] != "sql-query-canceled" or marker[10] not in (
                    "open-begin", "open-enter-v2", "open-enter-v3", "open-confirm-publication"):
                return None
            result["verbCensus"]["firstQueryCancel"] = {"reason": marker[12], "context": marker[13], "site": marker[14]}
            if marker[15] is not None:
                waits = int(marker[16])
                if (marker.group(5, 10, 12, 13, 14) != (
                        "initial-delivery", "open-enter-v2", "statement-timeout", "active", "consumer-admission")
                        or waits > 64 or (waits == 0 and marker.group(15, 17) != ("unknown", "unknown"))):
                    return None
                result["consumerAdmission"] = {"blocker": marker[15], "waits": waits, "transactionAge": marker[17]}
    return result


def test_diagnostics(path, root_test, predicates, *, timeout_seconds=None):
    # Только известные имена и ограниченные структурные проекции отдельных RID.
    names = {root_test, *(root_test + "/" + name for name in predicates)}
    if root_test == CASES["registry-installation-rid04"][0]:
        names.update(root_test + "/" + name + "/" + mode
                     for name in predicates for mode in ("S1", "S2"))
    if root_test == CASES["registry-installation-rid02"][0]:
        names.update(root_test + "/" + name for name in RID02_NESTED)
    if root_test == CASES["registry-installation-rid10"][0]:
        names.update(root_test + "/" + name for name in RID10_NESTED)
    names.update(root_test + "/" + name for name in RID_MATRIX_NESTED.get(root_test, frozenset()))
    known = {name: name for name in names}
    actions = {action: action for action in ("run", "pass", "fail", "skip")}
    result = {"status": "complete", "events": []}
    markers = None
    if (root_test in (CASES[suite][0] for suite in TIMED_NATIVE_DIAGNOSTICS)
            and type(timeout_seconds) is int and timeout_seconds > 0):
        markers = NativeFailureMarkers(timeout_seconds)
    watch_rid07 = root_test == CASES["registry-installation-rid07"][0]
    watch_role_readiness = (watch_rid07
                            or (markers is not None and root_test == CASES["registry-installation-rid11"][0]))
    watch_rid03 = root_test == CASES["registry-installation-rid03"][0]
    watch_rid05 = root_test == CASES["registry-installation-rid05"][0]
    watch_rid06 = root_test == CASES["registry-installation-rid06"][0]
    rid05_phase_leaves = {
        marker: {f"{root_test}/{case}/{mode}" for mode in ("S1", "S2")}
        for marker, (case, _, _) in RID05_PHASE_MARKERS.items() if watch_rid05 and case in predicates
    }
    rid05_recovery_leaves = rid05_phase_leaves.get(RID05_RECOVERY_FAILURE_PHASE_MARKER, set())
    watch_lifecycle_operation = watch_rid03 or watch_rid05 or watch_rid06 or watch_rid07
    rid03_anonymous_leaves = tuple(f"{root_test}/{RID03_ANONYMOUS_CASE}/{mode}"
                                  for mode in ("S1", "S2") if watch_rid03)
    watch_rid08 = root_test == CASES["registry-installation-rid08"][0]
    rid08_phases = (
        "initial-accounts", "window-elapsed", "snapshot-frozen", "future-account",
        "delivery-released", "first-delivery", "repeated-delivery",
    )
    rid08_progress = {}
    rid08_phase_marker = re.compile(
        r"[ \t]*installation_snapshot_native_test\.go:([1-9][0-9]{0,5}): RID08_PHASE ([a-z-]+)\n")
    watch_srci04_public = root_test == SRCI04_PUBLIC_TEST
    srci04_progress = 0
    srci04_phase_marker = re.compile(
        r"[ \t]*(installation_(?:srci04_(?:native_fixture|newman_public_roles)|native_fixture|newman_bridge)_test\.go)"
        r":([1-9][0-9]{0,5}): SRCI04_PUBLIC_PROGRESS ([a-z-]+)\n")
    watch_rid11 = root_test == CASES["registry-installation-rid11"][0]
    watch_rid09 = root_test == CASES["registry-installation-rid09"][0]
    watch_rid12 = root_test == CASES["registry-installation-rid12"][0]
    fixture_failures = RID_FIXTURE_FAILURES if watch_rid09 or watch_rid11 or watch_rid12 else {}
    if watch_rid05:
        fixture_failures = {
            **RID_FIXTURE_FAILURES,
            RID05_PRIMARY_ROWS_MARKER: (
                RID05_PRIMARY_ROWS_SOURCE, 'require.NoError(t, rowsErr, "primary row iteration")',
                "primaryRowsFailure", 1),
            RID05_RECOVERY_READ_ONLY_MARKER: (
                RID05_RECOVERY_READ_ONLY_SOURCE,
                'require.True(t, equal, "full primary/read/credential/business history changed within public phase")',
                "recoveryReadOnlyDiff", 1),
            RID05_RECOVERY_VERIFY_MARKER: (
                RID05_RECOVERY_READ_ONLY_SOURCE,
                'require.True(t, equal, "full VERIFY primary ledger changed")',
                "recoveryVerifyDiff", 1),
        }
    rid11_phases = ("fixture-prepared", "before-public-completed", "process-started",
                    "process-result-confirmed", "final-checks-completed")
    rid11_creator_sequences = {f"{root_test}/{leaf}": RID11_CREATOR_PREPARATION_PHASES + rid11_phases
                               for leaf in RID11_CREATOR_DELETION_LEAVES if watch_rid11}
    rid11_materialization_leaf = (
        f"{root_test}/{RID11_INPUT_AUTHN_MATRIX_CASE}/deleted-creator/S1/ACTIVE/negative"
        if watch_rid11 and RID11_INPUT_AUTHN_MATRIX_CASE in predicates else None
    )
    rid11_materialization_phase = "identity-delete-confirmed"
    rid11_materialization_progress = RID11_CREATOR_PREPARATION_PHASES.index(rid11_materialization_phase) + 1
    rid11_materialization_site = None
    rid11_creator_sites = {}
    rid11_progress = {}
    rid11_phase_marker = re.compile(
        r"[ \t]*installation_input_authn_native_test\.go:([1-9][0-9]{0,5}): RID11_PHASE ([a-z-]+)\n")
    seen, fragmented, sites = set(), set(), {}
    bounds = {}
    rid02_creator_site = None
    rid05_phase_lines = {}
    rid_fixture_sites = {}
    rid03_anonymous_registration_sites = None
    lifecycle_operation_failure_sites = None
    rid04_boundary_sites = None
    rid06_failed_startup_sites = None
    rid06_native_history_sites = None
    rid07_newman_phase_sites = None
    rid10_snapshot_sites = None
    rid12_newman_phase_sites = None
    rid12_projection_line = None
    for relative in ASSERTION_FILES:
        try:
            lines = (ROOT / relative).read_text(encoding="utf-8").splitlines()
            bounds[relative] = len(lines)
            for kind, (source, assertion, _, producer_count) in fixture_failures.items():
                if relative != source:
                    continue
                markers_found = {i for i, line in enumerate(lines, 1)
                                 if line.strip().startswith(f't.Logf("{kind} ')}
                assertions_found = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(markers_found) == producer_count and len(assertions_found) == 1:
                    rid_fixture_sites[kind] = markers_found, assertions_found[0]
            if rid05_phase_leaves and relative == RID05_RECOVERY_FAILURE_PHASE_SOURCE:
                for kind in rid05_phase_leaves:
                    producer = f't.Logf("{kind} phase=%s", phase)'
                    matches = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                    if len(matches) == 1:
                        rid05_phase_lines[kind] = matches[0]
            if watch_rid11 and relative == RID11_PHASE_SOURCE:
                for phase in RID11_CREATOR_PREPARATION_PHASES:
                    producer = f't.Log("RID11_PHASE {phase}")'
                    matches = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                    if len(matches) == 1:
                        rid11_creator_sites[phase] = matches[0]
            if rid11_materialization_leaf and relative == RID11_MATERIALIZATION_FAILURE_SOURCE:
                producer = (f't.Logf("{RID11_MATERIALIZATION_FAILURE_MARKER} class=%s context=%s", '
                            'rid09PrimaryRowsFailureClass(err), contextState)')
                matches = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                if len(matches) == 1:
                    rid11_materialization_site = matches[0]
            if (root_test == CASES["registry-installation-rid02"][0]
                    and relative == "cmd/kaname/installation_native_fixture_test.go"):
                matches = [i for i, line in enumerate(lines, 1)
                           if line.strip() == 'require.FailNow(t, "RID02 standing creator provisioning failed")']
                if len(matches) == 1:
                    rid02_creator_site = matches[0]
            if watch_rid03 and relative == RID03_ANONYMOUS_SOURCE:
                producer = (f't.Logf("{RID03_ANONYMOUS_REGISTRATION_MARKER} relation=%s code=%d", '
                            'tuple.relation, code)')
                assertion = 'if !assert.Equal(t, codes.OK, code, "ordinary anonymous fixture registration") {'
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid03_anonymous_registration_sites = (producer_sites[0], assertion_sites[0])
            if watch_lifecycle_operation and relative == RID_LIFECYCLE_OPERATION_FAILURE_SOURCE:
                producer = (f't.Logf("{RID_LIFECYCLE_OPERATION_FAILURE_MARKER} family=%s code=%d rollback=%t", '
                            'family, code, rollback)')
                assertion = "require.Nil(t, op.Error)"
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    lifecycle_operation_failure_sites = (producer_sites[0], assertion_sites[0])
            if root_test == CASES["registry-installation-rid04"][0] and relative == RID04_NATIVE_BOUNDARY_SOURCE:
                producer = f't.Logf("{RID04_NATIVE_BOUNDARY_MARKER} phase=%s", phase)'
                assertion = 'require.Equal(t, a.Projection, b.Projection)'
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid04_boundary_sites = (producer_sites[0], assertion_sites[0])
            if root_test == CASES["registry-installation-rid06"][0] and relative == RID06_FAILED_STARTUP_SOURCE:
                producer = f't.Logf("{RID06_FAILED_STARTUP_MARKER}%s", rejectionReason)'
                assertion = ('require.True(t, ok, "closed failed-startup replay and native Operation '
                             'proof required before restoration")')
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid06_failed_startup_sites = (producer_sites[0], assertion_sites[0])
                producer = (f't.Logf("{RID06_NATIVE_HISTORY_MARKER} fields=%s", '
                            'strings.Join(rid06NativeHistoryChanges(a, b), ","))')
                assertion = 'require.True(t, historyEqual, "full primary GD/G history must survive successful startup")'
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid06_native_history_sites = (producer_sites[0], assertion_sites[0])
            if watch_rid07 and relative == RID07_NEWMAN_SOURCE:
                producer = f't.Logf("{RID07_NEWMAN_PHASE_MARKER} phase=%s", phase)'
                assertion = ('require.Equal(t, a.Projection, b.Projection, '
                             '"complete projection and materializedAt preserved during one public phase")')
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid07_newman_phase_sites = (producer_sites[0], assertion_sites[0])
            if root_test == CASES["registry-installation-rid10"][0] and relative == RID10_SNAPSHOT_SOURCE:
                producer = f't.Logf("{RID10_PHASE_MARKER} phase=%s", phase)'
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1)
                                   if line.strip().startswith("require.Equal(t, e.Snapshot, after, ")]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid10_snapshot_sites = (producer_sites[0], assertion_sites[0])
            if watch_rid12 and relative == RID12_NEWMAN_SOURCE:
                producer = f't.Logf("{RID12_NEWMAN_PHASE_MARKER} phase=%s", phase)'
                assertion = ('require.Equal(t, a.Projection, b.Projection, '
                             '"complete public projection/materializedAt unchanged")')
                producer_sites = [i for i, line in enumerate(lines, 1) if line.strip() == producer]
                assertion_sites = [i for i, line in enumerate(lines, 1) if line.strip() == assertion]
                if len(producer_sites) == len(assertion_sites) == 1:
                    rid12_newman_phase_sites = (producer_sites[0], assertion_sites[0])
            if watch_rid12 and relative == "cmd/kaname/installation_newman_whole_projection_test.go":
                matches = [i for i, line in enumerate(lines, 1)
                           if line.strip().startswith('t.Logf("RID_PROJECTION accounts=')]
                if len(matches) == 1:
                    rid12_projection_line = matches[0]
        except (OSError, UnicodeError):
            continue
    rid03_names = set()
    if watch_rid03:
        rid03_names = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
    lifecycle_operation_leaves = {
        f"{root_test}/{name}" for name in RID_MATRIX_NESTED[root_test]
        if name.endswith(("/S1", "/S2")) and name.split("/", 1)[0] in predicates
        and (not watch_rid06 or name in RID06_RECOVERY_LEAVES)
    } if watch_lifecycle_operation else set()
    old_operation_diffs, old_operation_counts = {}, {}
    rid05_cleanup, ambiguous_cleanup = {}, set()
    projection_changes, ambiguous_projection = {}, set()
    binding_premise, ambiguous_premise = {}, set()
    role_readiness, ambiguous_role_readiness = {}, set()
    bounded_markers, invalid_bounded_markers = {}, set()
    safe_diffs = {}
    safe_diff_leaves, safe_diff_kind = set(), None
    safe_diff_limit = RID03_OPERATION_MARKER_LIMIT
    rid04_phases_by_leaf = {}
    if root_test == CASES["registry-installation-rid04"][0]:
        rid04_phases_by_leaf = {
            root_test + "/" + name + "/" + mode: phases
            for name, phases in RID04_READ_ONLY_PHASES.items() if name in predicates
            for mode in ("S1", "S2")
        }
        safe_diff_leaves = rid04_phases_by_leaf.keys()
        safe_diff_kind = "RID04_READ_ONLY_DIFF"
        safe_diff_limit = 1
    elif root_test in (CASES["registry-installation-rid03"][0], CASES["registry-installation-rid05"][0]):
        safe_diff_leaves = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
        safe_diff_kind = ("RID03_READ_ONLY_DIFF" if rid03_names else "RID05_OLD_OPERATION_DIFF")
    bounded_leaves, bounded_kinds = set(), ()
    rid04_boundary_phases_by_leaf = {}
    rid06_failed_startup_leaves = set()
    rid06_native_history_leaves = set()
    if root_test == CASES["registry-installation-rid02"][0]:
        bounded_leaves = {
            root_test + "/" + name for name in RID02_NESTED | {
                "stop_before_writer_before_commit_after_commit_before_terminal;_primary_recovery",
                "cancellation_and_reconciler_overlap_preserve_terminal_refusal",
            }
        }
        bounded_kinds = ("RID02_OPERATION_CENSUS", "RID02_STANDING_CREATOR")
    elif watch_rid03 or watch_rid05:
        bounded_leaves = set(rid03_anonymous_leaves) | lifecycle_operation_leaves
        bounded_kinds = (RID03_ANONYMOUS_REGISTRATION_MARKER, RID_LIFECYCLE_OPERATION_FAILURE_MARKER, *fixture_failures)
        bounded_kinds += tuple(rid05_phase_leaves)
    elif root_test == CASES["registry-installation-rid04"][0]:
        rid04_boundary_phases_by_leaf = {
            root_test + "/" + name + "/" + mode: phases
            for name, phases in RID04_NATIVE_BOUNDARY_PHASES.items() if name in predicates
            for mode in ("S1", "S2")
        }
        bounded_leaves = rid04_boundary_phases_by_leaf.keys()
        bounded_kinds = (RID04_NATIVE_BOUNDARY_MARKER, "RID_PROJECTION", "RID_ROLE_DELTA")
    elif watch_rid06:
        bounded_leaves = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
        bounded_kinds = ("RID_ROLE_DELTA", RID06_FAILED_STARTUP_MARKER, RID06_NATIVE_HISTORY_MARKER,
                         RID_LIFECYCLE_OPERATION_FAILURE_MARKER)
        rid06_failed_startup_leaves = {
            root_test + "/overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero/" + mode
            for mode in ("S1", "S2")
        }
        rid06_native_history_leaves = {
            root_test + "/no-revoke_overlap_twin_preserves_original_ID/" + mode for mode in ("S1", "S2")
        }
    elif watch_rid07:
        bounded_leaves = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
        bounded_kinds = (RID07_NEWMAN_PHASE_MARKER, RID_LIFECYCLE_OPERATION_FAILURE_MARKER)
    elif watch_rid09 or watch_rid11:
        bounded_leaves = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
        bounded_kinds = tuple(fixture_failures)
        if rid11_materialization_leaf:
            bounded_kinds += (RID11_MATERIALIZATION_FAILURE_MARKER,)
    elif root_test == CASES["registry-installation-rid10"][0]:
        bounded_leaves = {root_test + "/" + name for name in RID10_NESTED
                          if not name.endswith("-independent-twin")}
        bounded_kinds = ("RID10_SNAPSHOT", "RID_PROJECTION", RID10_PHASE_MARKER)
    elif watch_rid12:
        bounded_leaves = {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]}
        bounded_kinds = (RID12_NEWMAN_PHASE_MARKER, "RID_PROJECTION", *fixture_failures)
    premise_reasons = {
        "budget-or-facts", "retired-history", "inventory", "role-index", "user-index", "subject-census",
        "member-census", "duplicate-member", "member-clock-invalid", "member-clock-reversed",
        "member-clock-after-finish", "binding-status", "binding-lifecycle",
        "binding-subject", "roleless-binding", "role-live", "role-rules", "role-policy", "binding-scope",
        "iam-target", "iam-selector", "subject-type", "subject-user", "subject-reference",
        "account-reference", "desired-tuples", "duplicate-desired", "old-member-state", "missing-object-type",
        "scope-self-member", "scope-self-tuples", "old-member-desired", "ledger-shape", "ledger-object",
        "duplicate-ledger", "ledger-census",
    }
    premise_marker = re.compile(
        r"[ \t]*[a-z0-9_]+_test\.go:[1-9][0-9]{0,5}: "
        r"RID11_BINDING_PREMISE reason=([a-z-]{1,32})\n")
    projection_fields = ("accounts", "service_accounts", "groups", "members", "roles",
                         "bindings", "delegations", "catalog", "materialization")
    projection_marker = re.compile(
        r"[ \t]*installation_newman_whole_projection_test\.go:[1-9][0-9]{0,5}: RID_PROJECTION "
        + " ".join(field + "=(true|false)" for field in projection_fields) + r"\n")
    total = 0
    try:
        with path.open("rb") as stream:
            while True:
                line = stream.readline(1048577)
                if not line:
                    break
                total += len(line)
                if len(line) > 1048576 or total > 64 * 1048576:
                    result["status"] = "limit-exceeded"
                    break
                event = json.loads(line)
                if not isinstance(event, dict) or event.get("Package") != PACKAGE:
                    continue
                name, action = event.get("Test"), event.get("Action")
                if action == "output" and isinstance(name, str) and name in bounded_leaves:
                    output = event.get("Output")
                    for kind in bounded_kinds:
                        if kind == RID03_ANONYMOUS_REGISTRATION_MARKER and name not in rid03_anonymous_leaves:
                            continue
                        if kind == RID_LIFECYCLE_OPERATION_FAILURE_MARKER and name not in lifecycle_operation_leaves:
                            continue
                        if kind in rid05_phase_leaves and name not in rid05_phase_leaves[kind]:
                            continue
                        if kind == RID11_MATERIALIZATION_FAILURE_MARKER and name != rid11_materialization_leaf:
                            continue
                        if not isinstance(output, str) or kind not in output:
                            continue
                        key = (name, kind)
                        active = ((root_test, "run") in seen and (name, "run") in seen
                                  and not any((subject, end) in seen for subject in (root_test, name)
                                              for end in ("pass", "fail", "skip")))
                        if active and watch_rid12 and kind == "RID_PROJECTION":
                            active = (f"installation_newman_whole_projection_test.go:{rid12_projection_line}: "
                                      "RID_PROJECTION ") in output
                        if kind == RID11_MATERIALIZATION_FAILURE_MARKER:
                            active = active and rid11_progress.get(name) == rid11_materialization_progress
                        value = bounded_rid_marker(output, kind, bounds) if active else None
                        if value is None or key in bounded_markers:
                            invalid_bounded_markers.add(key)
                        elif key not in invalid_bounded_markers:
                            bounded_markers[key] = value
                if action == "output" and isinstance(name, str) and name in safe_diff_leaves:
                    output = event.get("Output")
                    if isinstance(output, str) and safe_diff_kind in output:
                        key = (name, safe_diff_kind)
                        active = ((root_test, "run") in seen and (name, "run") in seen
                                  and not any((subject, end) in seen for subject in (root_test, name)
                                              for end in ("pass", "fail", "skip")))
                        limit = bounds.get(DIFF_MARKER_SOURCES[safe_diff_kind], 0)
                        value = None
                        if active:
                            if safe_diff_kind == "RID04_READ_ONLY_DIFF":
                                value = read_only_diff(output, limit, safe_diff_kind, "phase",
                                                       rid04_phases_by_leaf[name])
                            elif safe_diff_kind == "RID03_READ_ONLY_DIFF":
                                value = rid03_read_only_diff(output, limit)
                            else:
                                value = rid03_old_operation_diff(output, limit, marker=safe_diff_kind)
                        prior = safe_diffs.get(key, [])
                        if value is None or value in prior or len(prior) >= safe_diff_limit:
                            invalid_bounded_markers.add(key)
                        elif key not in invalid_bounded_markers:
                            safe_diffs.setdefault(key, []).append(value)
                if (markers is not None and action == "output" and (root_test, "run") in seen
                        and (name is None or isinstance(name, str) and name in known)):
                    markers.observe(event.get("Output"))
                if (action == "output" and isinstance(name, str) and name in rid03_names
                        and (root_test, "run") in seen and (name, "run") in seen
                        and not any((name, end) in seen for end in ("pass", "fail", "skip"))):
                    diff = rid03_old_operation_diff(event.get("Output"), bounds.get(
                        "cmd/kaname/installation_newman_delegated_grant_test.go", 0))
                    if diff is not None:
                        count = old_operation_counts.get(name, 0) + 1
                        old_operation_counts[name] = count
                        if count <= RID03_OPERATION_MARKER_LIMIT:
                            old_operation_diffs.setdefault(name, []).append(diff)
                        else:
                            # Переполнение не должно оставлять правдоподобный неполный список.
                            old_operation_diffs.pop(name, None)
                if (root_test == CASES["registry-installation-rid05"][0]
                        and action == "output" and isinstance(name, str) and name in known
                        and (name, "run") in seen and (name, "fail") not in seen):
                    output = event.get("Output")
                    marker = re.fullmatch(
                        r"[ \t]*installation_newman_deletion_delta_test\.go:[1-9][0-9]{0,5}: "
                        r"RID05_CLEANUP policy=(true|false) binding=(true|false)"
                        r" facts=([0-9]{1,7})/([0-9]{1,7}) fga=([0-9]{1,7})/([0-9]{1,7})"
                        r" journal=([0-9]{1,7})/([0-9]{1,7}) reconcile=([0-9]{1,7})/([0-9]{1,7})\n",
                        output) if isinstance(output, str) and len(output) <= 240 else None
                    if marker:
                        if name in rid05_cleanup:
                            ambiguous_cleanup.add(name)
                        rid05_cleanup[name] = {
                            "policyEpochChanged": marker[1] == "true",
                            "bindingEpochChanged": marker[2] == "true",
                            "rowCountsBeforeAfter": {
                                table: [int(marker[i]), int(marker[i + 1])]
                                for i, table in ((3, "relation_fact"), (5, "fga_outbox"),
                                                 (7, "resource_journal"), (9, "resource_reconcile_outbox"))
                            },
                        }
                if (root_test in (CASES["registry-installation-rid06"][0], CASES["registry-installation-rid07"][0],
                                  CASES["registry-installation-rid11"][0])
                        and action == "output" and isinstance(name, str) and name in known
                        and (name, "run") in seen
                        and not any((name, end) in seen for end in ("pass", "fail", "skip"))):
                    output = event.get("Output")
                    marker = projection_marker.fullmatch(output) if isinstance(output, str) and len(output) <= 260 else None
                    if marker:
                        if name in projection_changes:
                            ambiguous_projection.add(name)
                        projection_changes[name] = [
                            field for field, changed in zip(projection_fields, marker.groups()) if changed == "true"
                        ]
                if (watch_role_readiness and action == "output" and isinstance(name, str) and name in known
                        and (name, "run") in seen
                        and not any((name, end) in seen for end in ("pass", "fail", "skip"))):
                    output = event.get("Output")
                    if isinstance(output, str) and "RID_ROLE_READINESS" in output:
                        observed = role_readiness_marker(output, bounds.get(
                            "cmd/kaname/installation_whole_delivery_native_test.go", 0))
                        if observed is None or name in role_readiness:
                            ambiguous_role_readiness.add(name)
                        else:
                            role_readiness[name] = observed
                    marker = (premise_marker.fullmatch(output)
                              if markers is not None and isinstance(output, str) and len(output) <= 180 else None)
                    if marker and marker[1] in premise_reasons:
                        if name in binding_premise:
                            ambiguous_premise.add(name)
                        binding_premise[name] = marker[1]
                if (action == "output" and isinstance(name, str) and name in known and name not in sites
                        and (name, "run") in seen
                        and not any((name, end) in seen for end in ("pass", "fail", "skip"))):
                    output = event.get("Output")
                    if watch_rid08 and isinstance(output, str) and "RID08_PHASE" in output:
                        phase = rid08_phase_marker.fullmatch(output)
                        count = rid08_progress.get(name, 0)
                        if (phase is not None and count >= 0 and count < len(rid08_phases)
                                and int(phase[1]) <= bounds.get("cmd/kaname/installation_snapshot_native_test.go", 0)
                                and phase[2] == rid08_phases[count]):
                            rid08_progress[name] = count + 1
                        else:
                            rid08_progress[name] = -1
                    if (watch_srci04_public and name == SRCI04_PUBLIC_IDENTITY and isinstance(output, str)
                            and "SRCI04_PUBLIC_PROGRESS" in output):
                        marker = srci04_phase_marker.fullmatch(output)
                        if (marker is not None and 0 <= srci04_progress < len(SRCI04_PUBLIC_PROGRESS_PHASES)
                                and int(marker[2]) <= bounds.get("cmd/kaname/" + marker[1], 0)
                                and marker[3] == SRCI04_PUBLIC_PROGRESS_PHASES[srci04_progress]):
                            srci04_progress += 1
                        else:
                            srci04_progress = -1
                    if watch_rid11 and isinstance(output, str) and "RID11_PHASE" in output:
                        phase = rid11_phase_marker.fullmatch(output)
                        count = rid11_progress.get(name, 0)
                        phases = rid11_creator_sequences.get(name, rid11_phases)
                        if (phase is not None and 0 <= count < len(phases) and phase[2] == phases[count]
                                and int(phase[1]) <= bounds.get(RID11_PHASE_SOURCE, 0)
                                and (phase[2] not in RID11_CREATOR_PREPARATION_PHASES
                                     or rid11_creator_sites.get(phase[2]) == int(phase[1]))):
                            rid11_progress[name] = count + 1
                        else:
                            rid11_progress[name] = -1
                    # Никакой сборки фрагментов: потеря координаты безопаснее ложной склейки.
                    if not isinstance(output, str) or output.count("\n") != 1 or not output.endswith("\n"):
                        fragmented.add(name)
                    elif re.match(r"^[ \t]*Error Trace:", output):
                        sites[name] = {"status": "unrecognized-trace"}
                        for relative, limit in bounds.items():
                            match = re.fullmatch(r"[ \t]*Error Trace:[ \t]+" +
                                re.escape(str(ROOT / relative)) + r":([1-9][0-9]{0,6})\n", output)
                            if match and int(match[1]) <= limit:
                                sites[name] = {"status": "matched", "file": relative, "line": int(match[1])}
                                break
                if not isinstance(action, str) or action not in actions:
                    continue
                if name is None:
                    if action == "run":
                        continue
                    key = (None, action)
                    row = {"scope": "package", "action": actions[action]}
                elif isinstance(name, str) and name in known:
                    key = (name, action)
                    row = {"scope": "test", "test": known[name], "action": actions[action]}
                else:
                    continue
                if key not in seen:
                    seen.add(key)
                    result["events"].append(row)
    except (ValueError, RecursionError):
        result["status"] = "malformed"
    except OSError:
        result["status"] = "unavailable"
    first = next((row["test"] for row in result["events"]
                  if row["scope"] == "test" and row["action"] == "fail"), None)
    if first is not None:
        if result["status"] != "complete":
            site = {"status": "incomplete-scan"}
        elif first in fragmented:
            site = {"status": "fragmented-output"}
        else:
            site = sites.get(first, {"status": "not-observed"})
        result["firstFailureSite"] = {"test": first, **site}
        if result["status"] == "complete" and watch_srci04_public and srci04_progress > 0:
            result["lastCompletedSRCI04PublicPhase"] = SRCI04_PUBLIC_PROGRESS_PHASES[srci04_progress - 1]
        if result["status"] == "complete" and rid08_progress.get(first, 0) > 0:
            result["lastCompletedRID08Phase"] = rid08_phases[rid08_progress[first] - 1]
        if (result["status"] == "complete" and rid11_progress.get(first, 0) > 0
                and not any((first, end) in seen for end in ("pass", "skip"))):
            result["lastCompletedRID11Phase"] = rid11_creator_sequences.get(first, rid11_phases)[rid11_progress[first] - 1]
        materialization_key = (first, RID11_MATERIALIZATION_FAILURE_MARKER)
        if (first == rid11_materialization_leaf
                and result.get("lastCompletedRID11Phase") == rid11_materialization_phase
                and materialization_key in bounded_markers and materialization_key not in invalid_bounded_markers):
            producer, failure = bounded_markers[materialization_key]
            if producer == rid11_materialization_site:
                result["materializationQueryFailure"] = failure
        for kind, leaves in rid05_phase_leaves.items():
            key = (first, kind)
            if (result["status"] == "complete" and first in leaves and first not in fragmented
                    and not any((first, end) in seen for end in ("pass", "skip"))
                    and key in bounded_markers and key not in invalid_bounded_markers):
                producer, phase = bounded_markers[key]
                if producer == rid05_phase_lines.get(kind):
                    result[RID05_PHASE_MARKERS[kind][2]] = phase
        if (result["status"] == "complete" and site.get("status") == "matched"
                and first in bounded_leaves
                and not any((first, end) in seen for end in ("pass", "skip"))):
            for kind, source, field in (
                    ("RID02_OPERATION_CENSUS", "cmd/kaname/installation_native_concurrency_test.go", "operationCensus"),
                    ("RID02_STANDING_CREATOR", "cmd/kaname/installation_native_fixture_test.go", "standingCreator"),
                    ("RID10_SNAPSHOT", RID10_SNAPSHOT_SOURCE, "snapshotChanges"),
                    ("RID_PROJECTION", RID10_SNAPSHOT_SOURCE, "changedProjectionFields")):
                key = (first, kind)
                if kind == "RID02_STANDING_CREATOR" and site.get("line") != rid02_creator_site:
                    continue
                if site.get("file") == source and key in bounded_markers and key not in invalid_bounded_markers:
                    value = bounded_markers[key]
                    result[field] = ([name for name, changed in value.items() if changed]
                                     if kind == "RID_PROJECTION" else value)
            operation_key = (first, RID_LIFECYCLE_OPERATION_FAILURE_MARKER)
            if (first in lifecycle_operation_leaves and site.get("file") == RID_LIFECYCLE_OPERATION_FAILURE_SOURCE
                    and operation_key in bounded_markers and operation_key not in invalid_bounded_markers):
                producer, value = bounded_markers[operation_key]
                family = value["family"]
                if (lifecycle_operation_failure_sites == (producer, site.get("line"))
                        and (watch_rid05 or family not in RID05_OPERATION_DELETE_FAMILIES)
                        and (not watch_rid06 or family in RID06_RECOVERY_FAMILIES)
                        and (watch_rid07 or family != RID07_OPERATION_REVOKE_FAMILY)):
                    result["operationFailure"] = value
            for kind, (source, _, field, _) in fixture_failures.items():
                key = (first, kind)
                if (kind not in rid_fixture_sites or site.get("file") != source
                        or key not in bounded_markers or key in invalid_bounded_markers):
                    continue
                producer, value = bounded_markers[key]
                producers, assertion = rid_fixture_sites[kind]
                if producer not in producers or site.get("line") != assertion:
                    continue
                if kind == RID_BINDING_CONVERGENCE_MARKER and value["phase"] != "before-fixture":
                    if watch_rid05 or watch_rid12 or not value["phase"].startswith("rid09-" if watch_rid09 else "rid11-"):
                        continue
                if (kind in (RID05_RECOVERY_READ_ONLY_MARKER, RID05_RECOVERY_VERIFY_MARKER)
                        and first not in rid05_recovery_leaves):
                    continue
                result[field] = value
            boundary_key = (first, RID04_NATIVE_BOUNDARY_MARKER)
            projection_key = (first, "RID_PROJECTION")
            if (first in rid04_boundary_phases_by_leaf and site.get("file") == RID04_NATIVE_BOUNDARY_SOURCE
                    and all(key in bounded_markers and key not in invalid_bounded_markers
                            for key in (boundary_key, projection_key))):
                producer_line, phase = bounded_markers[boundary_key]
                fields = [name for name, changed in bounded_markers[projection_key].items() if changed]
                if (rid04_boundary_sites == (producer_line, site.get("line"))
                        and phase in rid04_boundary_phases_by_leaf[first] and fields):
                    result["nativeBoundaryPhase"] = phase
                    result["changedProjectionFields"] = fields
                    role_key = (first, "RID_ROLE_DELTA")
                    if ("roles" in fields and role_key in bounded_markers
                            and role_key not in invalid_bounded_markers):
                        result["changedRoleFields"] = bounded_markers[role_key]
            key = (first, RID06_FAILED_STARTUP_MARKER)
            if (first in rid06_failed_startup_leaves and site.get("file") == RID06_FAILED_STARTUP_SOURCE
                    and key in bounded_markers and key not in invalid_bounded_markers):
                producer_line, reason = bounded_markers[key]
                if rid06_failed_startup_sites == (producer_line, site.get("line")):
                    result["failedStartupRejection"] = reason
            key = (first, RID06_NATIVE_HISTORY_MARKER)
            if (first in rid06_native_history_leaves and site.get("file") == RID06_FAILED_STARTUP_SOURCE
                    and key in bounded_markers and key not in invalid_bounded_markers):
                producer_line, fields = bounded_markers[key]
                if rid06_native_history_sites == (producer_line, site.get("line")):
                    result["changedNativeHistoryFields"] = fields
            key = (first, RID07_NEWMAN_PHASE_MARKER)
            if (site.get("file") == RID07_NEWMAN_SOURCE and key in bounded_markers
                    and key not in invalid_bounded_markers):
                producer_line, phase = bounded_markers[key]
                if rid07_newman_phase_sites == (producer_line, site.get("line")):
                    result["newmanPhase"] = phase
            key = (first, RID10_PHASE_MARKER)
            if (site.get("file") == RID10_SNAPSHOT_SOURCE and key in bounded_markers
                    and key not in invalid_bounded_markers):
                producer_line, phase = bounded_markers[key]
                if (rid10_snapshot_sites == (producer_line, site.get("line"))
                        and (phase == "twin") == first.endswith("-lawful-twin")):
                    result["snapshotPhase"] = phase
            phase_key = (first, RID12_NEWMAN_PHASE_MARKER)
            if (site.get("file") == RID12_NEWMAN_SOURCE
                    and all(key in bounded_markers and key not in invalid_bounded_markers
                            for key in (phase_key, projection_key))):
                producer_line, phase = bounded_markers[phase_key]
                fields = [name for name, changed in bounded_markers[projection_key].items() if changed]
                allowed_phases = {"before", "after-negative" if first.endswith("/negative") else "after-positive"}
                if first.endswith("/roles17/lawful-twin"):
                    allowed_phases.add("after-reorder")
                if rid12_newman_phase_sites == (producer_line, site.get("line")) and phase in allowed_phases and fields:
                    result["newmanPhase"] = phase
                    result["changedProjectionFields"] = fields
        if (site.get("file") == "cmd/kaname/installation_newman_deletion_delta_test.go"
                and first in rid05_cleanup and first not in ambiguous_cleanup):
            result["deleteCleanup"] = rid05_cleanup[first]
        if (site.get("file") in ("cmd/kaname/installation_newman_conflict_test.go",
                                "cmd/kaname/installation_newman_retirement_test.go")
                and first not in ambiguous_projection and projection_changes.get(first)):
            result["changedProjectionFields"] = projection_changes[first]
            key = (first, "RID_ROLE_DELTA")
            if (site["file"] == "cmd/kaname/installation_newman_retirement_test.go"
                    and "roles" in projection_changes[first] and key in bounded_markers
                    and key not in invalid_bounded_markers and (first, "pass") not in seen
                    and (first, "skip") not in seen):
                result["changedRoleFields"] = bounded_markers[key]
        if (result["status"] == "complete" and site.get("status") == "matched"
                and site.get("file") == "cmd/kaname/installation_whole_delivery_native_test.go"
                and first in role_readiness and first not in ambiguous_role_readiness
                and not any((first, end) in seen for end in ("pass", "skip"))):
            result["roleReadiness"] = role_readiness[first]
        if (site.get("file") == "cmd/kaname/installation_newman_input_authn_restore_test.go"
                and first not in ambiguous_premise and first in binding_premise):
            result["bindingRestorationPremise"] = binding_premise[first]
    if result["status"] == "complete":
        if watch_rid03 and (root_test, "run") in seen:
            anonymous_sites = []
            for name in rid03_anonymous_leaves:
                site = sites.get(name, {})
                if ((name, "fail") in seen and not any((name, end) in seen for end in ("pass", "skip"))
                        and name not in fragmented and site.get("status") == "matched"):
                    entry = {"test": name, "file": site["file"], "line": site["line"]}
                    key = (name, RID03_ANONYMOUS_REGISTRATION_MARKER)
                    if (site["file"] == RID03_ANONYMOUS_SOURCE and key in bounded_markers
                            and key not in invalid_bounded_markers):
                        producer, registration = bounded_markers[key]
                        if rid03_anonymous_registration_sites == (producer, site["line"]):
                            entry["registration"] = registration
                    anonymous_sites.append(entry)
            if anonymous_sites:
                result["anonymousFailureSites"] = anonymous_sites
        failures = [{"test": name, "diffs": old_operation_diffs[name]}
                    for name in sorted(old_operation_diffs)
                    if (name, "fail") in seen and not any(
                        (name, end) in seen for end in ("pass", "skip"))]
        read_only_failures = []
        for (name, kind), diffs in sorted(safe_diffs.items()):
            site = sites.get(name, {})
            # RID04 сохраняет исходную проверку полного снимка из RID03.
            assertion_kind = "RID03_READ_ONLY_DIFF" if kind == "RID04_READ_ONLY_DIFF" else kind
            if ((name, kind) in invalid_bounded_markers or name in fragmented
                    or (name, "fail") not in seen
                    or any((name, end) in seen for end in ("pass", "skip"))
                    or site.get("status") != "matched"
                    or site.get("file") != DIFF_MARKER_SOURCES[assertion_kind]):
                continue
            record = {"test": name, "diffs": diffs}
            (read_only_failures if kind in ("RID03_READ_ONLY_DIFF", "RID04_READ_ONLY_DIFF") else failures).append(record)
        if failures:
            result["oldOperationDiffs"] = failures
        if read_only_failures:
            result["readOnlyDiffs"] = read_only_failures
    if markers is not None:
        result["failureMarker"] = markers.verdict(result["status"], result.get("firstFailureSite", {}))
    return result


def startup_diagnostics(evidence, root_test, predicates, diagnostics, binary_sha):
    # Только первый fail на точной проверке результата запуска.
    site = diagnostics.get("firstFailureSite", {})
    if diagnostics.get("status") != "complete" or site.get("status") != "matched":
        return {"status": "first-failure-site-unavailable"}
    conflict_case = "independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION"
    catalog_only = (
        root_test == CASES["registry-installation-rid07"][0]
        and conflict_case in predicates
        and site.get("file") == RID07_CATALOG_ONLY_SOURCE
        and site.get("test") in {root_test + "/" + name for name in RID_MATRIX_NESTED[root_test]
                                 if name.startswith(conflict_case + "/")}
    )
    fixture_source = "cmd/kaname/installation_native_fixture_test.go"
    names = {root_test + "/" + name for name in predicates}
    if root_test == CATALOG_PUBLICATION_TEST:
        names.add(root_test)
    if root_test == CASES["registry-installation-rid04"][0]:
        names = {name + "/" + mode for name in names for mode in ("S1", "S2")}
    if root_test == CASES["registry-installation-rid02"][0]:
        names.update(root_test + "/" + name for name in RID02_NESTED)
    serve_dir = "serve-001"
    wrong_site = "not-first-startbase-failure"
    if catalog_only:
        fixture_source = RID07_CATALOG_ONLY_SOURCE
        # 003 — уже проверенный отказ установки, 004 — восстановление каталога.
        serve_dir = "serve-004"
        wrong_site = "not-first-catalog-only-failure"
    elif site.get("file") != fixture_source or site.get("test") not in names:
        return {"status": "not-first-startbase-failure"}
    try:
        source_lines = (ROOT / fixture_source).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return {"status": "unavailable-fixture-source"}
    location = site.get("line")
    if type(location) is not int or not 2 <= location <= len(source_lines):
        return {"status": wrong_site}
    tail = [line.strip() for line in source_lines[max(0, location - 5):location]]
    stock_base = ["base, err := session.StartBase(ctx, f.writerPlan)", "require.NoError(t, err)"]
    selectable_base = ["base, err = options.accessLabelGiven.authority.startBase(t, f)", "} else {",
                       "base, err = session.StartBase(ctx, f.writerPlan)", "}", "require.NoError(t, err)"]
    if catalog_only:
        if tail[-2:] != ["p, err := w.f.session.StartMountedCatalogOnly(w.f.given.ctx, input, w.delivery.RegistrationWriters, dir)",
                         "require.NoError(t, err)"]:
            return {"status": wrong_site}
    elif tail[-2:] != stock_base and tail != selectable_base:
        return {"status": wrong_site}
    name = site["test"]
    events = diagnostics.get("events", [])
    first = next((i for i, row in enumerate(events) if row.get("action") == "fail"), None)
    if (first is None or events[first].get("test") != name
            or not any(row.get("test") == name and row.get("action") == "run" for row in events[:first])
            or any(row.get("test") == name and row.get("action") in ("pass", "skip") for row in events[:first])):
        return {"status": "unbound-failure"}
    fixture = "case-" + hashlib.sha256(name.encode()).hexdigest()

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result

    def read(parts, limit):
        # Каждый каталог и файл открывается относительно fd без следования ссылкам.
        fd = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in (fixture, *parts[:-1]):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(leaf, "rb") as stream:
                before = os.fstat(stream.fileno())
                need(stat.S_ISREG(before.st_mode) and before.st_size <= limit)
                raw = stream.read(limit + 1)
                after = os.fstat(stream.fileno())
                need(len(raw) <= limit and len(raw) == before.st_size == after.st_size)
                need(before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)
                return raw
        except FileNotFoundError:
            return None
        finally:
            os.close(fd)

    def receipt(parts):
        raw = read(parts, 4096)
        return None if raw is None else json.loads(raw, object_pairs_hook=unique)

    try:
        need(receipt(("test-identity.json",)) == {"testIdentity": name})
        process_dir = (serve_dir, "process")
        process = receipt((*process_dir, "process.json"))
        terminal = receipt((*process_dir, "terminal.json"))
        wait = receipt((*process_dir, "catalog-only-await.json")) if catalog_only else None
        result = {"status": "observed", "process": "receipt-absent", "terminal": "receipt-absent"}
        if catalog_only:
            result.update(phase="catalog-only", readinessWait={"status": "receipt-absent"})
        if process is None:
            need(terminal is None and wait is None)
            return result  # Не утверждаем, что exec точно не происходил без process receipt.
        need(type(process) is dict and set(process) == {"pid", "binarySHA256", "configSHA256"})
        need(type(process["pid"]) is int and 0 < process["pid"] <= 2147483647)
        need(isinstance(binary_sha, str) and re.fullmatch(r"[a-f0-9]{64}", binary_sha))
        need(process["binarySHA256"] == binary_sha)
        need(isinstance(process["configSHA256"], str) and re.fullmatch(r"[a-f0-9]{64}", process["configSHA256"]))
        config = read((serve_dir, "config.yaml"), 65536)
        need(config is not None and hashlib.sha256(config).hexdigest() == process["configSHA256"])
        result["process"] = "matched-binary-and-config"
        if terminal is not None:
            need(type(terminal) is dict and set(terminal) == {"pid", "exited", "exitCode"})
            need(type(terminal["pid"]) is int and terminal["pid"] == process["pid"] and terminal["exited"] is True)
            need(type(terminal["exitCode"]) is int and -1 <= terminal["exitCode"] <= 255)
            result.update(terminal="matched-process", exitCode=terminal["exitCode"])
        if catalog_only:
            if wait is None:
                return result
            need(type(wait) is dict and set(wait) == {"pid", "outcome", "stage"})
            need(type(wait["pid"]) is int and wait["pid"] == process["pid"])
            need(wait["outcome"] in ("process-exited", "deadline", "canceled"))
            need(wait["stage"] in ("not-probed", "tls", "jwks", "readyz", "unknown"))
            result["readinessWait"] = {"status": "matched-process", "outcome": wait["outcome"], "stage": wait["stage"]}
            # terminal.json после очистки не доказывает выход во время AwaitReady.
            if wait["outcome"] != "process-exited":
                return result
            need(terminal is not None)
        # main.go bootstrap logger пишет эти четыре сообщения только в stderr.
        messages = {"refusal domain declaration failed": "refusal-domain",
                    "config load failed": "config-load", "config validation failed": "config-validation",
                    "kaname exited with error": "serve"}
        # Только фиксированные префиксы ошибок запуска. Суффикс не выходит наружу.
        prefixes = {"registration-account-writers: ": "registration-writer-plan",
                    "module identities: ": "module-identities", "refusal domain: ": "refusal-domain",
                    "посадка процесса: ": "process-posture",
                    "sign-in lane: authn.login.verifier-capacity: предел памяти средой не наложен": "sign-in-memory-limit-missing",
                    "sign-in lane: authn.login.verifier-capacity =": "sign-in-memory-budget",
                    "предел соединений базы не прочитан: ": "database-connection-limit-read",
                    "KANAME_REPOSITORY__POSTGRES__MAX_CONNS / KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET: ": "database-connection-budget",
                    "состояние схем базы не прочитано: ": "database-schema-read",
                    "load server mTLS config: ": "server-mtls",
                    "public listener mTLS creds: ": "public-listener-mtls",
                    "internal listener mTLS creds: ": "internal-listener-mtls",
                    "metrics listener mTLS config: ": "metrics-listener-mtls"}
        try:
            raw = read((*process_dir, "stderr.jsonl"), 262144)
            if raw is None:
                result["bootstrap"] = {"status": "log-absent"}
                return result
            need(not raw or raw.endswith(b"\n"))  # Фрагменты не склеиваются и не признаются событием.
            lines = raw.splitlines(keepends=True)
            need(len(lines) <= 1024)
            found = []
            origins = []
            origin_message = "kaname startup error origin"
            origin_source = "cmd/kaname/serve.go"
            origin_classes = {"other", "context-canceled", "context-deadline", "address-in-use",
                              "connection-refused", "permission", "not-exist", "file", "database", "network"}
            for event_index, line in enumerate(lines):
                need(len(line) <= 32768 and line.endswith(b"\n"))
                event = json.loads(line, object_pairs_hook=unique)
                need(type(event) is dict)
                message = event.get("msg")
                if message == origin_message:
                    need(set(event) == {"time", "level", "msg", "source", "line", "class"})
                    need(isinstance(event["time"], str) and event["level"] == "ERROR")
                    need(event["source"] == origin_source and type(event["line"]) is int)
                    need(isinstance(event["class"], str) and event["class"] in origin_classes)
                    source_lines = (ROOT / origin_source).read_text(encoding="utf-8").splitlines()
                    need(1 <= event["line"] <= len(source_lines))
                    need(re.fullmatch(r"\s*return startupFailureAt\(.+", source_lines[event["line"] - 1]))
                    origins.append(({"source": origin_source, "line": event["line"],
                                     "class": event["class"]}, event_index))
                    continue
                if not isinstance(message, str) or message not in messages:
                    continue
                need(set(event) == {"time", "level", "msg", "err"})
                need(isinstance(event["time"], str) and event["level"] == "ERROR" and isinstance(event["err"], str))
                cause = "unclassified"
                if messages[message] == "serve":
                    for prefix, value in prefixes.items():
                        if event["err"].startswith(prefix):
                            cause = value
                            break
                elif messages[message] == "config-validation" and event["err"] in (
                    "registration-account-writers must be explicitly declared",
                    "registration-account-writers.assignments must be explicitly declared (an empty list disables registrars)",
                ):
                    cause = "registration-writer-declaration"
                found.append({"stage": messages[message], "cause": cause})
                fatal_index = event_index
            need(len(found) <= 1 and len(origins) <= 1)
            if origins:
                need(found and found[0]["stage"] == "serve" and origins[0][1] < fatal_index)
            if found and terminal is not None and terminal["exitCode"] == 1:
                result["bootstrap"] = {"status": "fatal-exit-matched", **found[0]}
                result["startupOrigin"] = ({"status": "matched-return", **origins[0][0]}
                                           if origins else {"status": "not-observed"})
            elif found:
                result["bootstrap"] = {"status": "event-without-matching-exit"}
            else:
                # terminal после cleanup сам по себе не отличает ранний выход от остановки по readiness timeout.
                result["bootstrap"] = {"status": "no-known-fatal-event"}
        except (OSError, ValueError, TypeError, Rejected, RecursionError):
            result["bootstrap"] = {"status": "invalid-or-unavailable"}
        return result
    except (OSError, ValueError, TypeError, Rejected, RecursionError):
        return {"status": "invalid-or-unavailable"}


def native_partition(suite, partition, collection):
    groups = NATIVE_PARTITIONS[suite]
    need(partition in groups)
    _, all_predicates, all_phase_count = CASES[suite]
    phase_ids = [folder["name"].split(" — ", 1)[0] for folder in collection["item"]]
    prefix = suite + "-"
    need(len(phase_ids) == len(set(phase_ids)) == all_phase_count)
    need(all(phase.startswith(prefix) for phase in phase_ids))
    covered_predicates, covered_phases = set(), set()
    selections = {}
    for group, (predicates, phase_pattern, phase_count) in groups.items():
        phases = {phase for phase in phase_ids if re.fullmatch(phase_pattern, phase.removeprefix(prefix))}
        need(len(phases) == phase_count and not covered_phases.intersection(phases))
        need(len(predicates) == len(set(predicates)) and not covered_predicates.intersection(predicates))
        covered_predicates.update(predicates)
        covered_phases.update(phases)
        selections[group] = frozenset(predicates), frozenset(phases)
    need(covered_predicates == all_predicates and covered_phases == set(phase_ids))
    # Go matches each slash-delimited component independently, including names with a literal slash.
    prefixes = {predicate.split("/", 1)[0] for predicate in all_predicates}
    need(len(prefixes) == len(all_predicates))
    return selections[partition]


def judge_test(path, root_test, predicates, *, nested_selection=None):
    need(nested_selection is None or root_test in RID_MATRIX_NESTED and nested_selection <= RID_MATRIX_NESTED[root_test])
    running, passed, terminal = set(), set(), []
    with path.open() as stream:
        for line in stream:
            event = json.loads(line)
            need(event.get("Package") == PACKAGE)
            name, action = event.get("Test"), event.get("Action")
            need(action not in ("fail", "skip"))
            if name:
                need(name == root_test or name.startswith(root_test + "/"))
                if action == "run":
                    need(name not in running)
                    running.add(name)
                if action == "pass":
                    need(name in running and name not in passed)
                    passed.add(name)
            elif action in ("pass", "fail"):
                terminal.append(action)
    need(root_test in passed and passed == running and terminal == ["pass"])
    if root_test in RID_MATRIX_NESTED:
        # Литеральный slash внутри имени t.Run не создаёт промежуточного узла.
        # Засчитываем предикаты только после равенства полного множества узлов.
        nested = RID_MATRIX_NESTED[root_test] if nested_selection is None else nested_selection
        nested = {name for name in nested if any(name.startswith(predicate + "/") for predicate in predicates)}
        expected = {root_test, *(root_test + "/" + name for name in predicates | nested)}
        need(running == expected)
        direct = set(predicates)
    else:
        direct = {name.split("/", 1)[1] for name in passed if name.count("/") == 1}
        need(direct == predicates)
    if root_test == CATALOG_PUBLICATION_TEST:
        need(running == {root_test, *(root_test + "/" + name for name in predicates)})
    if root_test == CASES["registry-installation-rid10"][0]:
        expected = {root_test, *(root_test + "/" + name for name in predicates | RID10_NESTED)}
        need(running == expected)
    return {"ok": True, "passedTests": len(passed), "skippedTests": 0, "failedTests": 0,
            "directPredicates": sorted(direct)}


def judge_publication_receipt(evidence, artifact_hashes):
    """Проверяет закрытую схему наблюдений без учётных данных."""
    root = evidence / ("case-" + hashlib.sha256(CATALOG_PUBLICATION_TEST.encode()).hexdigest())
    need(root.is_dir() and not root.is_symlink())
    need(sorted(evidence.glob("**/publication-native-observations.json")) ==
         [root / "publication-native-observations.json"])
    need(not list(evidence.glob("**/newman/stdout")))

    def unique(pairs):
        value = {}
        for key, item in pairs:
            need(key not in value)
            value[key] = item
        return value

    def read(*parts):
        path = root
        for part in parts:
            path = path / part
            need(not path.is_symlink())
        need(path.is_file() and path.stat().st_size <= 16384)
        value = json.loads(path.read_bytes(), object_pairs_hook=unique)
        need(type(value) is dict)
        return value

    need(read("test-identity.json") == {"testIdentity": CATALOG_PUBLICATION_TEST})
    pg_caps = read("pg-resource-caps.json")
    pg_owner = read("pg-ownership.json")
    expected_caps = {"memory": 1 << 30, "memorySwap": 1 << 30, "nanoCPUs": 10**9}
    need(set(pg_caps) == {"containerId", *expected_caps})
    need(type(pg_caps["containerId"]) is str and re.fullmatch(r"[a-f0-9]{64}", pg_caps["containerId"]))
    need(pg_caps["containerId"] == pg_owner.get("containerId"))
    need(all(type(pg_caps[key]) is int and pg_caps[key] == expected for key, expected in expected_caps.items()))
    observed = read("publication-native-observations.json")
    need(set(observed) == {
        "test", "replicaPIDs", "binarySHA256", "migratorSHA256", "firstRevision",
        "finalRevision", "finalDigest", "firstConvergenceMs", "secondConvergenceMs",
        "configuredWindowMs", "unchangedMigrationHead", "migrationLedgerSHA256", "transport", "owner",
        "protectedSelector",
    })
    need(observed["test"] == CATALOG_PUBLICATION_TEST)
    need(observed["binarySHA256"] == artifact_hashes["kaname"])
    need(observed["migratorSHA256"] == artifact_hashes["kaname-migrator"])
    need(observed["firstRevision"] == "2" and observed["finalRevision"] == "3")
    need(type(observed["finalDigest"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}", observed["finalDigest"]))
    need(type(observed["migrationLedgerSHA256"]) is str and re.fullmatch(r"[a-f0-9]{64}", observed["migrationLedgerSHA256"]))
    need(type(observed["unchangedMigrationHead"]) is int and observed["unchangedMigrationHead"] > 0)
    need(type(observed["configuredWindowMs"]) is int and observed["configuredWindowMs"] == 15000)
    for field in ("firstConvergenceMs", "secondConvergenceMs"):
        need(type(observed[field]) is int and 0 <= observed[field] <= observed["configuredWindowMs"])
    need(observed["transport"] == "production REST TLS presented Bearer")
    need(observed["owner"] == "migrator follow-publications")
    selector = observed["protectedSelector"]
    need(type(selector) is dict and set(selector) == {
        "modelRevision", "modelDigest", "refusalGRPCCodes", "acceptedRoleId",
    })
    need(selector["modelRevision"] == observed["finalRevision"] and selector["modelDigest"] == observed["finalDigest"])
    refusals = selector["refusalGRPCCodes"]
    need(type(refusals) is dict and set(refusals) == {"unpublished", "ordinary", "undeclared", "clusterOnly"})
    # The Go test requires codes.InvalidArgument for each refusal.
    need(all(type(code) is int and code == 3 for code in refusals.values()))
    role_id = selector["acceptedRoleId"]
    need(type(role_id) is str and re.fullmatch(r"rol[0-9a-hjkmnp-tv-z]{17}", role_id))
    pids = observed["replicaPIDs"]
    need(type(pids) is list and len(pids) == 2 and all(type(pid) is int and pid > 0 for pid in pids))
    need(pids[0] != pids[1])
    for ordinal, pid in enumerate(pids, 1):
        replica = "publication-replica-" + str(ordinal)
        process = read(replica, "process", "process.json")
        need(set(process) == {"pid", "binarySHA256", "configSHA256"})
        need(type(process["pid"]) is int and process["pid"] == pid)
        need(process["binarySHA256"] == artifact_hashes["kaname"])
        config = root / replica / "config.yaml"
        need(config.is_file() and not config.is_symlink())
        need(process["configSHA256"] == sha(config))
        terminal = read(replica, "process", "terminal.json")
        need(set(terminal) == {"pid", "exited", "exitCode"})
        need(type(terminal["pid"]) is int and terminal["pid"] == pid)
        need(terminal["exited"] is True and type(terminal["exitCode"]) is int and terminal["exitCode"] == 0)
    return {"ok": True, "receiptSHA256": sha(root / "publication-native-observations.json"),
            "postgresResourceCaps": expected_caps, **observed}


def judge_srci04_initializer(evidence, test):
    # The standard Go judge verifies RUN/PASS and the package terminal; exactly
    # two nodes also excludes any extra nested case from this diagnostic suite.
    need(test["passedTests"] == 2)
    identity = SRCI04_INITIALIZER_IDENTITY
    root = evidence / ("case-" + hashlib.sha256(identity.encode()).hexdigest())
    need(root.is_dir() and not root.is_symlink())
    need(list(evidence.glob("*/pg-ownership.json")) == [root / "pg-ownership.json"])
    need(not any(evidence.rglob("newman")))
    identity_path = root / "test-identity.json"
    need(identity_path.is_file() and not identity_path.is_symlink() and identity_path.stat().st_size <= 256)
    raw_identity = identity_path.read_bytes()
    # The fixture writes this one-field compact Go JSON object. Compare the
    # bytes so duplicate keys cannot parse as the expected identity.
    need(raw_identity == json.dumps({"testIdentity": identity}, separators=(",", ":")).encode("ascii"))
    return {"scope": "initializer-only", "testIdentity": identity,
            "identityReceiptSHA256": hashlib.sha256(raw_identity).hexdigest()}


def read_owned_json(path, limit):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result

    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit)
    raw = path.read_bytes()
    need(len(raw) <= limit)
    doc = json.loads(raw, object_pairs_hook=unique)
    need(type(doc) is dict)
    return raw, doc


def prepare_srci04_public(private, env, node, module, executable_sha):
    scripts = ROOT / "tests/newman/scripts"
    runner = scripts / "run-rid-native.cjs"
    seed_path = ROOT / "tests/authz-fixtures/seed_own_stand.py"
    spec = importlib.util.spec_from_file_location("srci04_owned_stand_seed", seed_path)
    seed = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(seed)
    roles = seed.system_role_prev_ids(seed.tree_migrations())
    admin, viewer = roles["systemAdminRolePrevId"], roles["systemViewerRolePrevId"]
    need(admin != viewer and all(re.fullmatch(r"rol[0-9a-z]+", role) for role in (admin, viewer)))
    env.update(KANAME_SRCI04_PUBLIC_ACCEPTANCE="1", KANAME_SRCI04_PREVIOUS_ADMIN_ROLE_ID=admin,
               KANAME_SRCI04_PREVIOUS_VIEWER_ROLE_ID=viewer)

    expected = {"nodeSHA256": sha(node), "runnerSHA256": sha(runner),
                "toolTreeSHA256": tree_sha(module), "testExecutableSHA256": executable_sha}
    package_sha = sha(module / "package.json")
    collections = {}
    for selection, digest in SRCI04_PUBLIC_COLLECTIONS.items():
        path = private / f"iam-role-srci04-{selection}.postman_collection.json"
        need(command([sys.executable, "-B", str(scripts / "srci04_public_fixture.py"), selection],
                     env, path, timeout=30) == 0)
        need(sha(path) == digest)
        path.chmod(0o400)
        manifest = private / f"srci04-{selection}-expected-identities.json"
        write_json(manifest, dict(expected, collectionSHA256=digest))
        manifest.chmod(0o400)
        prefix = f"KANAME_SRCI04_{selection.upper()}_"
        env[prefix + "COLLECTION"] = str(path)
        env[prefix + "EXPECTED_IDENTITIES_FILE"] = str(manifest)
        collections[selection] = (path, manifest)
    return expected, package_sha, collections


def judge_owned_newman_parent(path):
    raw, audit = read_owned_json(path, 16384)
    required = ("allFourStreams", "actualFD5Secrets", "nodeIdentity", "preStdinIdentity",
                "postACKIdentity", "nodeAbsent", "groupAbsent", "toolTree", "allToolIdentityReads")
    need(set(audit) == {"Checks", "Streams", "Errors"} and audit["Errors"] in (None, []))
    need(all(audit["Checks"].get(key) is True for key in required))
    streams = audit["Streams"]
    need(all(type(streams[key]) is int and streams[key] == 4
             for key in ("Requested", "Metadata", "Read", "JWTChecks", "PEMChecks")))
    need(type(streams["SecretChecks"]) is int and streams["SecretChecks"] > 0
         and streams["Errors"] in (None, []))
    _, terminal = read_owned_json(path.parent / "terminal.json", 16384)
    need(set(terminal) == {"pid", "exited", "exitCode", "signaled", "signal"})
    need(terminal["exited"] is True and terminal["signaled"] is False and terminal["signal"] == "signal -1")
    need(type(terminal["pid"]) is int and terminal["pid"] > 0)
    need(type(terminal["exitCode"]) is int and terminal["exitCode"] == 0)
    return hashlib.sha256(raw).hexdigest()


def match_owned_census(actual, expected):
    return type(actual) is dict and actual == expected and all(
        type(actual[key]) is type(value) for key, value in expected.items())


def judge_owned_newman_phase(report, label, case, leaves, collection, digest, expected, package_sha, ca_sha, run_id):
    raw, doc = read_owned_json(report, 262144)
    need(type(doc.get("schemaVersion")) is int and doc["schemaVersion"] == 1 and doc["ok"] is True)
    need(doc["caseId"] == case and doc["producer"] == {
        "runId": run_id, "testExecutableSHA256": expected["testExecutableSHA256"]})
    need(doc["collectionSHA256"] == digest and doc["collection"] == collection)
    folders = [folder["name"] for folder in collection["item"] if folder["name"].startswith(case + " — ")]
    need(folders == [doc["selectedFolder"]])
    need(doc["caSHA256"] == ca_sha and doc["actualOrigin"] == "https://localhost:9098")
    need(doc["newmanVersion"] == "6.2.2" and doc["newmanPackageSHA256"] == package_sha)
    need(all(doc[key] == expected[key] for key in ("nodeSHA256", "runnerSHA256", "toolTreeSHA256")))
    tree = doc["toolTree"]
    need(tree["algorithm"] == "rid-tool-tree-v1" and tree["requireCacheAttested"] is True)
    need(tree["beforeSHA256"] == tree["afterSHA256"] == expected["toolTreeSHA256"])
    need(type(tree["files"]) is int and 0 < tree["files"] <= 32768
         and type(tree["bytes"]) is int and 0 < tree["bytes"] <= 256 * 1048576)

    actual = doc["run"]["executions"]
    need(type(actual) is list)
    index, assertions = 0, 0
    outcomes = []
    for short_name, source_index, method, status, terminal_checks, poll_limit in leaves:
        name = f"{case} :: {short_name}"
        start = index
        while index < len(actual) and actual[index]["item"] == {"name": name}:
            index += 1
        pending = index - start - 1
        need(0 <= pending <= poll_limit)
        for offset, row in enumerate(actual[start:index]):
            need("requestError" not in row and row["actualExpectedOrigin"] is True)
            need(type(row["sourceLeafIndex"]) is int and row["sourceLeafIndex"] == source_index)
            need(row["request"] == {"method": method, "url": {"raw": "[runtime URL withheld]"}})
            need(match_owned_census(row["response"], {"code": status}))
            checks = terminal_checks if offset == pending else 1
            actual_checks = row["assertions"]
            need(type(actual_checks) is list and len(actual_checks) == checks)
            for ordinal, check in enumerate(actual_checks):
                need(match_owned_census(check, {"assertion": f"assertion-{ordinal}", "skipped": False}))
            assertions += checks
        outcomes.append({"step": short_name, "status": status, "terminalAssertions": terminal_checks,
                         "pendingPolls": pending})
    need(index == len(actual))
    counters = dict.fromkeys(("unanswered", "failed", "skipped", "failureCount", "wrongOrigin",
                              "unexpectedItems", "emptyAssertionRequests"), 0)
    counters.update(declaredRequests=len(leaves), uniqueRequests=len(leaves), requests=index,
                    assertions=assertions, missing=[])
    need(match_owned_census(doc["counts"], counters))
    stats = doc["run"]["stats"]
    need(match_owned_census(stats["requests"], {"total": index, "failed": 0}))
    need(match_owned_census(stats["assertions"], {"total": assertions, "failed": 0, "skipped": 0}))
    return {"phase": label, "case": case, "requests": index, "assertions": assertions,
            "reportSHA256": hashlib.sha256(raw).hexdigest(), "outcomes": outcomes}


def judge_srci04_public(evidence, test, prepared, node, module, run_id):
    expected, package_sha, collections = prepared
    identity = SRCI04_PUBLIC_TEST + "/" + SRCI04_INITIALIZER_CHILD
    root = evidence / ("case-" + hashlib.sha256(identity.encode()).hexdigest())
    need(root.is_dir() and not root.is_symlink() and test["passedTests"] == 2)
    need(test["directPredicates"] == [SRCI04_INITIALIZER_CHILD])
    _, identity_doc = read_owned_json(root / "test-identity.json", 256)
    need(identity_doc == {"testIdentity": identity})
    need(list(evidence.glob("*/pg-ownership.json")) == [root / "pg-ownership.json"])
    need(not (root / "pki").is_symlink())
    ca = root / "pki" / "ca.crt"
    need(ca.is_file() and not ca.is_symlink())
    ca_sha = sha(ca)

    runner = ROOT / "tests/newman/scripts/run-rid-native.cjs"
    need(sha(node) == expected["nodeSHA256"] and sha(runner) == expected["runnerSHA256"])
    need(tree_sha(module) == expected["toolTreeSHA256"] and sha(module / "package.json") == package_sha)
    parsed = {}
    for selection, (path, manifest) in collections.items():
        digest = SRCI04_PUBLIC_COLLECTIONS[selection]
        raw, parsed[selection] = read_owned_json(path, 262144)
        need(hashlib.sha256(raw).hexdigest() == digest)
        _, manifest_doc = read_owned_json(manifest, 4096)
        need(manifest_doc == dict(expected, collectionSHA256=digest))

    labels = [root / f"newman-{phase[0]}" for phase in SRCI04_PUBLIC_PHASES]
    reports = [label / "newman/stdout" for label in labels]
    audits = [label / "newman/parent-structured-audit.json" for label in labels]
    operations = labels[0] / "srci04-operations.json"
    need(sorted(evidence.rglob("newman/stdout")) == sorted(reports))
    need(sorted(evidence.rglob("newman/parent-structured-audit.json")) == sorted(audits))
    need(list(evidence.rglob("srci04-operations.json")) == [operations])
    phases = []
    for (label, selection, case, leaves), report, audit in zip(SRCI04_PUBLIC_PHASES, reports, audits):
        need(not report.parent.parent.is_symlink() and not report.parent.is_symlink())
        phase = judge_owned_newman_phase(report, label, case, leaves, parsed[selection],
                                  SRCI04_PUBLIC_COLLECTIONS[selection], expected, package_sha, ca_sha, run_id)
        phase["parentAuditSHA256"] = judge_owned_newman_parent(audit)
        phases.append(phase)
    operation_raw, operation_doc = read_owned_json(operations, 4096)
    before, after = operation_doc["operationsBefore"], operation_doc["operationsAfter"]
    need(type(before) is int and type(after) is int and 0 <= before == after)
    need(operation_doc == {
        "runId": run_id, "caseId": SRCI04_REFUSAL_CASE, "leaf": "srci04-grant-old-admin",
        "operationsBefore": before, "operationsAfter": after, "newmanReceiptSHA256": phases[0]["reportSHA256"]})
    return {"scope": "signed-public-SRCI04-SRCI08", "testIdentity": identity, "phases": phases,
            "refusalOperations": {"before": before, "after": after,
                                  "receiptSHA256": hashlib.sha256(operation_raw).hexdigest()}}


def judge_published_full_positive(evidence, test, expected, package_sha, identity_file, run_id):
    identity = PUBLISHED_FULL_POSITIVE_IDENTITY
    root = evidence / ("case-" + hashlib.sha256(identity.encode()).hexdigest())
    need(root.is_dir() and not root.is_symlink() and test["passedTests"] == 2)
    need(test["directPredicates"] == [PUBLISHED_FULL_POSITIVE_CHILD])
    _, identity_doc = read_owned_json(root / "test-identity.json", 256)
    need(identity_doc == {"testIdentity": identity})
    need(sorted(evidence.rglob("pg-ownership.json")) == [root / "pg-ownership.json"])
    need(not (root / "pki").is_symlink())
    ca = root / "pki" / "ca.crt"
    need(ca.is_file() and not ca.is_symlink())

    raw, collection = read_owned_json(PUBLISHED_FULL_POSITIVE_COLLECTION, 262144)
    need(hashlib.sha256(raw).hexdigest() == PUBLISHED_FULL_POSITIVE_DIGEST == expected["collectionSHA256"])
    _, manifest_doc = read_owned_json(identity_file, 4096)
    need(manifest_doc == expected)
    phase_path = root / f"newman-{PUBLISHED_FULL_POSITIVE_PHASE}" / "newman"
    need(not phase_path.parent.is_symlink() and not phase_path.is_symlink())
    report, audit = phase_path / "stdout", phase_path / "parent-structured-audit.json"
    need(sorted(evidence.rglob("newman/stdout")) == [report])
    need(sorted(evidence.rglob("newman/parent-structured-audit.json")) == [audit])
    phase = judge_owned_newman_phase(report, PUBLISHED_FULL_POSITIVE_PHASE, PUBLISHED_FULL_POSITIVE_CASE,
                                    PUBLISHED_FULL_POSITIVE_LEAVES, collection, PUBLISHED_FULL_POSITIVE_DIGEST,
                                    expected, package_sha, sha(ca), run_id)
    phase["parentAuditSHA256"] = judge_owned_newman_parent(audit)
    for outcome, leaf, route in zip(phase["outcomes"], PUBLISHED_FULL_POSITIVE_LEAVES, PUBLISHED_FULL_POSITIVE_ROUTES):
        outcome.update(sourceLeafIndex=leaf[1], method=leaf[2], pathTemplate=route)
    return {"testIdentity": identity, "phases": [phase]}


def hosted_memory_scope():
    # Читаем предел области процесса из ядра. GOMEMLIMIT не ограничивает RSS
    # и не подтверждает условие запуска полосы входа.
    need(os.geteuid() != 0)
    rows = Path("/proc/self/cgroup").read_text().splitlines()
    memberships = [row.removeprefix("0::") for row in rows if row.startswith("0::")]
    need(len(memberships) == 1)
    member = Path(memberships[0])
    need(member.is_absolute() and member.as_posix() == memberships[0]
         and member != Path("/") and ".." not in member.parts)
    group = Path("/sys/fs/cgroup").joinpath(*member.parts[1:])
    memory = (group / "memory.max").read_text().strip()
    swap = (group / "memory.swap.max").read_text().strip()
    need(memory == "4294967296" and swap == "0")
    return {"memoryMaxBytes": int(memory), "memorySwapMaxBytes": int(swap), "unprivileged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=CASES, required=True)
    parser.add_argument("--private-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--require-hosted-memory-scope", action="store_true")
    parser.add_argument("--rid11-group", choices=("input", "identity", "proof-authority", "availability"))
    parser.add_argument("--rid11-mode", choices=("s1", "s2"))
    parser.add_argument("--rid12-group", choices=("shape", "bounds", "enum-catalog"))
    parser.add_argument("--partition")
    args = parser.parse_args()
    os.umask(0o077)
    root_test, predicates, phase_count = CASES[args.suite]
    publication_suite = args.suite == CATALOG_PUBLICATION_SUITE
    initializer_suite = args.suite == SRCI04_INITIALIZER_SUITE
    public_suite = args.suite == SRCI04_PUBLIC_SUITE
    published_full_suite = args.suite == PUBLISHED_FULL_POSITIVE_SUITE
    native_only = publication_suite or initializer_suite
    group = args.rid11_group
    need(group is None or args.suite == "registry-installation-rid11")
    mode = args.rid11_mode
    need(mode is None or group is not None)
    hosted_rid11_key_list = args.require_hosted_memory_scope and (group, mode) == ("identity", "s2")
    rid12_group = args.rid12_group
    need(rid12_group is None or args.suite == "registry-installation-rid12")
    partition = args.partition
    need(partition is None or partition in NATIVE_PARTITIONS.get(args.suite, {}))
    go_test_filter = "^" + root_test + "$"
    if initializer_suite or public_suite or published_full_suite:
        child = PUBLISHED_FULL_POSITIVE_CHILD if published_full_suite else SRCI04_INITIALIZER_CHILD
        go_test_filter += "/^" + child + "$"
    selected_phases = None
    extra = NATIVE_EXTRA_SECONDS.get(args.suite, 0)
    test_seconds = TEST_SECONDS + extra
    outer_seconds = OUTER_SECONDS + extra
    summary = {"schemaVersion": 1, "ok": False, "suite": args.suite, "status": "precondition-failed"}
    need(args.private_dir.is_absolute() and args.out.is_absolute())
    private, output = args.private_dir.resolve(), args.out.resolve()
    # Свежий закрытый каталог исключает смешивание доказательств разных вызовов.
    need(private.is_absolute() and output != private and private not in output.parents)
    need(ROOT != private and ROOT not in private.parents)
    need(ROOT != output and ROOT not in output.parents)
    need(not private.exists() and not output.exists())
    private.mkdir(mode=0o700, parents=True)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence = private / "evidence"
    evidence.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("KANAME_")}
    env.pop("NODE_OPTIONS", None)
    env.pop("NODE_PATH", None)
    started = False
    before = None
    try:
        if args.require_hosted_memory_scope or initializer_suite or public_suite:
            summary["status"] = "hosted-memory-scope-invalid"
            need(args.require_hosted_memory_scope)
            summary["nativeProcessScope"] = hosted_memory_scope()
            summary["status"] = "precondition-failed"
        need(sys.platform == "linux" and ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0)
        started = True
        def interrupted(_signum, _frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM, interrupted)
        for tool in ("go", "docker", "bash", "openssl", "python3"):
            need(shutil.which(tool))
        if not native_only:
            node = Path(os.environ["KANAME_RID_NODE_BINARY"])
            module = Path(os.environ["KANAME_RID_NEWMAN_MODULE"])
            need(node.is_absolute() and module.is_absolute())
            node, module = node.resolve(strict=True), module.resolve(strict=True)
            need(json.loads((module / "package.json").read_bytes())["version"] == "6.2.2")
        # Пользовательские NODE_OPTIONS и отключение штатного сборщика контейнеров не наследуются.
        env.pop("TESTCONTAINERS_RYUK_DISABLED", None)
        env.update(GOMAXPROCS="2", GOMEMLIMIT="3GiB", CGO_ENABLED="0")
        source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL).decode().strip()
        need(re.fullmatch(r"[a-f0-9]{40}", source))
        need(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"],
                                         cwd=ROOT, stderr=subprocess.DEVNULL))
        source_tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT,
                                              stderr=subprocess.DEVNULL).decode().strip()
        need(re.fullmatch(r"[a-f0-9]{40}", source_tree))
        summary["sourceTree"] = source_tree
        summary["sourceRevision"] = source
        summary["status"] = "build-failed"
        bins = private / "bin"
        bins.mkdir(mode=0o700)
        for name, package, test in (("kaname", "./cmd/kaname", False),
                                    ("kaname-migrator", "./cmd/migrator", False),
                                    ("rid-tests", "./cmd/kaname", True)):
            argv = ["go", "test", "-c"] if test else ["go", "build"]
            need(command([*argv, "-p=1", "-o", str(bins / name), package], env,
                         private / (name + "-build.log")) == 0)
        artifact_hashes = {name: sha(bins / name) for name in ("kaname", "kaname-migrator", "rid-tests")}
        expected = {"testExecutableSHA256": artifact_hashes["rid-tests"]}
        collector_sha = None
        if public_suite:
            summary["status"] = "signed-public-setup-failed"
            public_prepared = prepare_srci04_public(private, env, node, module, artifact_hashes["rid-tests"])
            expected = public_prepared[0]
        elif published_full_suite:
            summary["status"] = "published-full-positive-setup-failed"
            runner = ROOT / "tests/newman/scripts/run-rid-native.cjs"
            need(sha(PUBLISHED_FULL_POSITIVE_COLLECTION) == PUBLISHED_FULL_POSITIVE_DIGEST)
            package_sha = sha(module / "package.json")
            expected.update(nodeSHA256=sha(node), runnerSHA256=sha(runner), toolTreeSHA256=tree_sha(module),
                            collectionSHA256=PUBLISHED_FULL_POSITIVE_DIGEST)
        elif not native_only:
            runner = ROOT / "tests/newman/scripts/run-rid-native.cjs"
            collection = ROOT / "tests/newman/collections" / (args.suite + ".postman_collection.json")
            collector = ROOT / "tests/newman/scripts/collect-rid-native.py"
            expected = {"nodeSHA256": sha(node), "runnerSHA256": sha(runner),
                        "toolTreeSHA256": tree_sha(module), "collectionSHA256": sha(collection),
                        "testExecutableSHA256": sha(bins / "rid-tests")}
            collector_sha = sha(collector)
            spec = importlib.util.spec_from_file_location("rid_native_collector", collector)
            impl = importlib.util.module_from_spec(spec)
            sys.dont_write_bytecode = True
            spec.loader.exec_module(impl)
        nested_selection = None
        if group is not None:
            source_collection = json.loads(collection.read_bytes())
            need(sha(collection) == expected["collectionSHA256"])
            if mode is None:
                phase_count = len(impl.rid11_phase_groups(source_collection)[group])
            else:
                selected_phases = impl.rid11_mode_phase_groups(source_collection)[f"{group}-{mode}"]
                phase_count = len(selected_phases)
                env["KANAME_RID11_MODE"] = mode.upper()
                summary["rid11Mode"] = mode
            variants = frozenset(variant.lower() for variant in impl.RID11_GROUP_VARIANTS[group])
            nested_selection = frozenset(
                name for name in RID_MATRIX_NESTED[root_test]
                if name.split("/")[1] in variants and (mode is None or name.split("/")[2].lower() == mode)
            )
            # У отрицательных сценариев удаления создателя есть третий этап после отзыва ключа.
            extra_phases = sum(name.split("/")[1] == "deleted-creator" and name.endswith("/negative")
                               for name in nested_selection)
            need(2 * len(nested_selection) + extra_phases == phase_count)
            env["KANAME_RID11_CASE_GROUP"] = group
            summary["rid11Group"] = group
            summary["producerSHA256"] = sha(Path(__file__).resolve())
        elif rid12_group is not None:
            need(sha(collection) == expected["collectionSHA256"])
            selected_phases = impl.rid12_phase_groups(json.loads(collection.read_bytes()))[rid12_group]
            phase_count = len(selected_phases)
            names = {name.lower() for name in impl.RID12_GROUP_CASES[rid12_group]}
            nested_selection = frozenset(name for name in RID_MATRIX_NESTED[root_test]
                                         if name.rsplit("/", 2)[1].lower() in names)
            need(2 * len(nested_selection) + (rid12_group == "bounds") == phase_count)
            group_predicates = {
                "absent_and_empty_GD_field_normal_full_seed_success_zero_GD": "bounds",
                "UNSPECIFIED_unknown_enum_iam_module_role_type_rejected_exact_fields": "enum-catalog",
            }
            predicates = frozenset(name for name in predicates if group_predicates.get(name, rid12_group) == rid12_group)
            env["KANAME_RID12_CASE_GROUP"] = rid12_group
            summary["rid12Group"] = rid12_group
            summary["producerSHA256"] = sha(Path(__file__).resolve())
        elif partition is not None:
            predicates, selected_phases = native_partition(args.suite, partition, json.loads(collection.read_bytes()))
            phase_count = len(selected_phases)
            prefixes = [re.escape(name.split("/", 1)[0]) for name in sorted(predicates)]
            go_test_filter += "/^(" + "|".join(prefixes) + ")$"
            summary["partition"] = partition
            if args.suite == "registry-installation-rid09":
                summary["producerSHA256"] = sha(Path(__file__).resolve())
        identity_file = private / "expected-identities.json"
        write_json(identity_file, expected)
        run_id = args.suite.removeprefix("registry-installation-") + "-ci-" + uuid.uuid4().hex
        env.update(KANAME_RID_EVIDENCE=str(evidence), KANAME_RID_BINARY=str(bins / "kaname"),
                   KANAME_RID_BINARY_SHA256=artifact_hashes["kaname"],
                   KANAME_RID_MIGRATOR=str(bins / "kaname-migrator"))
        if publication_suite:
            env["KANAME_CATALOG_PUBLICATION_ACCEPTANCE"] = "1"
        elif initializer_suite:
            env["KANAME_SRCI04_NATIVE_ACCEPTANCE"] = "1"
            summary["producerSHA256"] = sha(Path(__file__).resolve())
        elif published_full_suite:
            identity_file.chmod(0o400)
            env.update(KANAME_PUBLISHED_FULL_POSITIVE_ACCEPTANCE="1", KANAME_RID_NODE_BINARY=str(node),
                       KANAME_RID_NEWMAN_MODULE=str(module), KANAME_RID_EXPECTED_IDENTITIES_FILE=str(identity_file),
                       KANAME_RID_RUN_ID=run_id)
            summary["producerSHA256"] = sha(Path(__file__).resolve())
        elif public_suite:
            env.update(KANAME_RID_NODE_BINARY=str(node), KANAME_RID_NEWMAN_MODULE=str(module),
                       KANAME_RID_RUN_ID=run_id)
            summary["producerSHA256"] = sha(Path(__file__).resolve())
        else:
            env.update(KANAME_RID_ACCEPTANCE="1", KANAME_RID_NEWMAN="1",
                       KANAME_RID_NODE_BINARY=str(node), KANAME_RID_NEWMAN_MODULE=str(module),
                       KANAME_RID_EXPECTED_IDENTITIES_FILE=str(identity_file), KANAME_RID_RUN_ID=run_id)
        summary.update(status="native-test-failed", expectedIdentities=expected, artifactSHA256=artifact_hashes,
                       collectorSHA256=collector_sha, runIdSHA256=hashlib.sha256(run_id.encode()).hexdigest(),
                       testDeadlineSeconds=test_seconds, outerDeadlineSeconds=outer_seconds)
        before = {"containers": frozenset(docker(["ps", "-aq", "--no-trunc"], env)),
                  "volumes": frozenset(docker(["volume", "ls", "-q"], env))}
        need(all(re.fullmatch(r"[a-f0-9]{64}", cid) for cid in before["containers"]))
        write_json(private / "docker-before.json", {key: sorted(value) for key, value in before.items()})
        summary["status"] = "native-test-command-failed"
        test_started = time.monotonic_ns()
        try:
            rc = command(["go", "tool", "test2json", "-t", "-p", PACKAGE, str(bins / "rid-tests"),
                          "-test.v=test2json", "-test.parallel=1", "-test.run=" + go_test_filter,
                          "-test.count=1", f"-test.timeout={test_seconds}s"], env, private / "test.jsonl",
                         cwd=ROOT / "cmd/kaname", timeout=outer_seconds)
        finally:
            if args.suite in TIMED_NATIVE_DIAGNOSTICS:
                # Только длительность команды по монотонным часам, без абсолютного времени.
                summary["testElapsedMilliseconds"] = max(0, (time.monotonic_ns() - test_started) // 1000000)
                if sys.exc_info()[0] is not None:
                    summary["testDiagnostics"] = test_diagnostics(
                        private / "test.jsonl", root_test, predicates, timeout_seconds=test_seconds)
        summary["testExitCode"] = rc if type(rc) is int and -255 <= rc <= 255 else None
        if rc != 0 and not initializer_suite:
            summary["testDiagnostics"] = test_diagnostics(
                private / "test.jsonl", root_test, predicates, timeout_seconds=test_seconds)
        need(rc == 0)
        summary["status"] = "native-test-verdict-failed"
        try:
            summary["test"] = judge_test(private / "test.jsonl", root_test, predicates, nested_selection=nested_selection)
        except (Rejected, ValueError, OSError, TypeError, RecursionError):
            if not initializer_suite:
                summary["testDiagnostics"] = test_diagnostics(
                    private / "test.jsonl", root_test, predicates, timeout_seconds=test_seconds)
            raise
        summary["status"] = "receipt-proof-failed"
        need(all(sha(bins / name) == value for name, value in artifact_hashes.items()))
        if publication_suite:
            summary["publication"] = judge_publication_receipt(evidence, artifact_hashes)
        elif initializer_suite:
            initializer_receipt = judge_srci04_initializer(evidence, summary["test"])
            need(sha(Path(__file__).resolve()) == summary["producerSHA256"])
        elif public_suite:
            public_receipt = judge_srci04_public(evidence, summary["test"], public_prepared, node, module, run_id)
            need(sha(Path(__file__).resolve()) == summary["producerSHA256"])
        elif published_full_suite:
            need(sha(Path(__file__).resolve()) == summary["producerSHA256"])
            need(sha(node) == expected["nodeSHA256"] and sha(runner) == expected["runnerSHA256"])
            need(tree_sha(module) == expected["toolTreeSHA256"] and sha(module / "package.json") == package_sha)
            published_full_receipt = judge_published_full_positive(
                evidence, summary["test"], expected, package_sha, identity_file, run_id)
        else:
            need(sha(node) == expected["nodeSHA256"] and tree_sha(module) == expected["toolTreeSHA256"])
            need(sha(runner) == expected["runnerSHA256"] and sha(collector) == collector_sha)
            if "producerSHA256" in summary:
                need(sha(Path(__file__).resolve()) == summary["producerSHA256"])
            reports = sorted(evidence.glob("**/newman/stdout"))
            need(len(reports) == phase_count)
            merged = impl.combine(collection, reports, run_id, expected["testExecutableSHA256"], expected,
                                  rid11_group=group if mode is None else None, selected_phases=selected_phases,
                                  require_rid11_key_list=hosted_rid11_key_list)
            need(len(merged["sources"]) == phase_count)
            write_json(private / "combined.json", merged)
            # Проецируются только проверенные числовые поля и хеши, ни один HTTP-запрос/ответ.
            summary["phases"] = [{"phaseSHA256": hashlib.sha256(row["phase"].encode()).hexdigest(),
                                  "reportSHA256": row["reportSHA256"], "requests": row["requests"],
                                  "uniqueRequests": row["uniqueRequests"], "assertions": row["assertions"]}
                                 for row in merged["sources"]]
            summary["counts"] = {"phases": phase_count, "requests": merged["run"]["stats"]["requests"]["total"],
                                 "assertions": merged["run"]["stats"]["assertions"]["total"]}
        need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                     stderr=subprocess.DEVNULL).decode().strip() == source)
        need(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"],
                                         cwd=ROOT, stderr=subprocess.DEVNULL))
        need(subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT,
                                     stderr=subprocess.DEVNULL).decode().strip() == source_tree)
        summary["status"] = "cleanup-proof-failed"
        summary["cleanup"] = cleanup(evidence, env, before, root_test)
        need(summary["cleanup"]["ok"])
        need(subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT,
                                     stderr=subprocess.DEVNULL).decode().strip() == source_tree)
        if initializer_suite:
            need(summary["cleanup"]["containers"] == 1)
            need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                         stderr=subprocess.DEVNULL).decode().strip() == source)
            need(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"],
                                             cwd=ROOT, stderr=subprocess.DEVNULL))
            summary["initializer"] = initializer_receipt
        if public_suite:
            need(summary["cleanup"]["containers"] == 1)
            need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                         stderr=subprocess.DEVNULL).decode().strip() == source)
            need(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"],
                                             cwd=ROOT, stderr=subprocess.DEVNULL))
            summary["signedPublic"] = public_receipt
        if published_full_suite:
            need(summary["cleanup"]["containers"] == 1)
            summary["publishedFullPositive"] = published_full_receipt
        if hosted_rid11_key_list:
            summary["rid11Route"] = merged["rid11Route"]
        summary.update(ok=True, status="passed")
    except (Exception, KeyboardInterrupt):
        # Исключения могут содержать закрытые пути/ответы: наружу идёт только стадия отказа.
        if started and "cleanup" not in summary:
            try:
                summary["cleanup"] = cleanup(evidence, env, before, root_test)
            except Exception:
                summary["cleanup"] = {"ok": False}
    finally:
        if not summary["ok"] and "testDiagnostics" in summary:
            summary["startupDiagnostics"] = startup_diagnostics(
                evidence, root_test, predicates, summary["testDiagnostics"], summary["artifactSHA256"]["kaname"])
        write_json(output, summary)
    print(json.dumps({"ok": summary["ok"], "status": summary["status"]}))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt):
        print(json.dumps({"ok": False, "status": "invalid-or-unavailable-output"}))
        sys.exit(1)
