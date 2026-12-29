#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Select and verify the operation recovery cases in both chart-own entries."""

import argparse
import json
import re
import sys
from itertools import product
from pathlib import Path

MODULE = "github.com/PRO-Robotech/kaname"
PG_PACKAGE = "internal/repo/kaname/pg"
CREDENTIAL_KINDS = ("CREDENTIAL_KIND_SECRET", "CREDENTIAL_KIND_KEYPAIR")
ROLLBACK_CASES = ("confirmed-rollback", "lost-rollback-reply")
LAUNCHER_FROM_210 = (
    "TestManagedUpRealLauncherPostgreSQL/TestManagedUpProvisionedOperationBootstrapTailFrom210"
)
LAUNCHER_DIAGNOSTIC = re.compile(
    r"[ \t]+managed_up_launcher_integration_test\.go:[1-9][0-9]{0,5}: "
    r"(launcher test assertion at operation_bootstrap_tail_postgresql_test\.go:[1-9][0-9]{0,5}"
    r"|migration interruption expected-head=[1-9][0-9]{13} observed-head=(?:-1|0|[1-9][0-9]{0,13})"
    r" expected-count=1 observed-count=(?:-1|0|[1-9][0-9]{0,5})"
    r"|launcher test timed out after 100s)\n?"
)
# The launcher emits up to eight assertions, eight counters and one timeout.
LAUNCHER_DIAGNOSTIC_LIMIT = 17
TRANSFER_DRAIN_PREFIX = "TestOperationWriterLiveTransferPostgreSQL/delivery-"
TRANSFER_ASSERTION = re.compile(
    r"[ \t]+(operation_transfer_live_(?:integration|delivery)_test\.go:[1-9][0-9]{0,5}):[ \t]*\n?"
)


def paths(*levels):
    return tuple("/".join(parts) for parts in product(*levels))


def under(prefix, names):
    return paths((prefix,), names)


CREDENTIAL_RECOVERY = (
    "commit-recovery",
    *under("commit-recovery", CREDENTIAL_KINDS),
    *paths(
        ("commit-recovery",), CREDENTIAL_KINDS,
        ("commit-rollback", "original-rpc", "verification-unavailable", "rpc-stopped",
         "receipt-substitution", "author-substitution"),
    ),
    *under("commit-recovery", ("substituted-admissions", "cancel-wins", "recovery-wins",
                               "independent-admissions")),
    *under("commit-recovery/substituted-admissions", ("admission", "target", "key", "account", "author")),
)
CREDENTIAL_DELIVERY = "TestOperationTarget_CredentialDelivery"
CREDENTIAL_DELIVERY_CASES = paths(("iam.serviceAccount", "iam.user"), CREDENTIAL_KINDS)

ENTRY = {
    "cmd/migrator": {
        "TestHistoricalOperationExecutionMigrationCLIRoundTrip": (
            "single-down", "targeted-down", "single-down-round-trip", "targeted-down-round-trip",
        ),
        "TestManagedUpRejectsHistoricalOperationExecutionLedger": ("foreign-199-ledger", "foreign-200-origin"),
        "TestManagedAuthorityCommandRejectsMisplacedHandoff": (
            "up", "down", "unsupported_authority_action", "invalid_authority_handoff", "both_handoffs",
        ),
        "TestManagedUpCommandSelection": (),
        "TestManagedUpConnectorOnlyAttemptsOnce": (),
        "TestManagedUpTicketStrict": """
            empty null array trailing unknown duplicate wrong_case missing_false null_bool float
            overflow wrong_type negative_challenge uppercase_binding empty_binding ledger_length
        """.split(),
        "TestManagedUpPostgreSQL": (
            "handoff", "session_loss", "real_migration_chain_and_installed_origin",
            *under("handoff", (
                "same_backend_across_Goose,_binding_and_reserved_locks",
                "a_foreign_prefix_cannot_be_checkpointed_by_the_next_managed_commit",
                "wrong_database", "wrong_backend_and_advisory_key_space",
                "exclusive_initialization_has_not_downgraded",
                "ledger_stamp,_foreign_version_and_allowed_missing_version",
                "legacy_inactive_rows_prevent_Goose_from_skipping_a_required_reapply",
                "inherited_ledger_rows_cannot_participate_in_a_managed_plan",
                "nontransactional_plan_cannot_create_ledger",
            )),
            *under("session_loss", (
                "lost_child_before_Goose", "parent_exits_between_DDL_and_commit",
                "exclusive_initializer_waits_for_parent_and_child_fails_closed",
            )),
        ),
        "TestManagedAuthorityInitializationProfiles": (),
        "TestManagedAuthorityRealLauncherPostgreSQL": (
            "TestManagedAuthorityWithRealMigrator", "TestManagedUpProvisionedFullAuthority",
        ),
        "TestManagedUpRealLauncherPostgreSQL": (
            "TestManagedUpWithRealMigrator", "TestManagedUpProvisionedOperationBootstrap",
            "TestManagedUpProvisionedOperationBootstrapTail", "TestManagedUpProvisionedOperationBootstrapTailFrom210",
            "TestManagedUpProvisionedOperationBootstrapTailFrom211",
        ),
        "TestManagedUpRealLauncherAfterPostmasterRestart": (
            "TestManagedUpAfterPostmasterRestart_before", "TestManagedUpAfterPostmasterRestart_after",
        ),
        "TestOperationTransferInterruptedSource": (
            "status-before-restart", "continuity-requires-restart", "status-after-restart",
            "inspect-requires-continuity", "seal-rejects-stale-review",
            "seal-requires-continuity", "seal-records-only-wal-boundary",
            "restarted-source-has-no-predecessor",
        ),
    },
    # Each half runs two packages at a time. Run legacy upgrade fixtures
    # alongside the launcher, separate from live transfers and current writers.
    PG_PACKAGE: {
        "TestManagedFullAuthorityTransitions": (),
        "TestManagedFullAuthorityKeepsActiveGen1": (),
        "TestModuleSeedApprovalReplaysUnpublishedFullUnderSharedAuthority": (),
        "TestOperationExecutionMigrationRoundTrip": ("fresh-and-populated",),
        "TestOperationLegacyRecoveryOracle": """
            block-reports-success-for-active-user disable-reports-success-for-enabled-service-account
            revoke-reports-success-for-active-binding older-command-adopts-later-commands-result
            single-connection-is-held-while-resolver-acquires oldest-skips-starve-resolvable-operation
        """.split(),
        "TestOperationLegacyTerminalDuringMigration": (),
        "TestOperationLegacyTerminalTransition": (),
    },
    "cmd/kaname": {
        "TestReplicaReadinessTracksPublishedOperationAuthority": (
            "pending_approval", "closed_source", "different_instance", "different_timeline", "managed_read_handoff",
        ),
        "TestCatalogPublicationOperationReceiptSurvivesCommitReplyLoss": (),
        "TestOperationExecutionInternalListenerReadOnly": (),
        "TestOperationExecutionInventory": (),
        "TestOperationExecutionInventoryRejectsMissingAndExtraWiring": """
            provider_binding_without_its_receipt provider_revoke_loses_receipt
            provider_command_without_admission provider_command_loses_response
            unfenced_dispatch bypass_terminal_guard dispatcher_drops_cleanup_outcome
            unconditional_terminal_failure cleanup_marker_is_dropped_during_panic
            SA_issue_ignores_failed_write_rollback
            cleanup_canceled_with_caller recovery_walks_new_deadlines_forever
            cutoff_confirmation_checks_the_partial_outcome_phase cancel_read_needs_the_original_attempt
            copied_authority_can_confirm
            stale_epoch_can_claim promoted_replica_invents_an_interrupted_outcome restore_settles_unknown_debt
            missing_admission missing_owner_predicate missing_attempt_predicate missing_business_effect
            lost_cancellation_commit_lacks_confirmation cancellation_confirmation_lost_transaction_status
            cancellation_ignores_commit_witness recovery_ignores_commit_witness
            recovery_loses_approved_predecessor recovery_confirmation_lost_transaction_status
            missing_proof missing_primary_confirmation second_proof recovery_starts_before_authority
            commit_before_proof proof_before_business_effect proof_in_another_transaction
            commit_another_transaction ignored_proof_error ignored_proof_error_from_guard
            proof_on_only_one_branch shared_writer_drops_callback_proof_error
            operation_uses_ordinary_transaction_cleanup ordinary_write_uses_operation_cleanup
            operation_writer_discards_rollback_outcome staged_revoke_discards_rollback_outcome
            prepared_writer_suppresses_receipt_error prepared_writer_loses_rollback_marker
            prepared_writer_retries_failed_cleanup isolated_writer_ignores_rejected_proof
            expiry_skips_its_separate_attempt_guard swapped_revocation_phases
            revocation_accepts_a_missing_cutoff_witness cutoff_rollback_masks_commit_outcome
            JTI_rollback_masks_commit_outcome cutoff_confirmation_leaves_its_transaction_open
            cutoff_confirmation_ignores_its_authority revocation_confirms_on_a_copied_instance
            revocation_confirms_from_a_stale_epoch revocation_confirms_against_an_incomplete_restore
            known_commit_refusal_treated_as_success revocation_failure_loses_execution_identity
            revocation_terminal_write_keeps_caller_cancellation catalog_repeat_skips_proof second_commit
        """.split(),
        "TestOperationExecutionInventoryRejectsMissingSQLProof": """
            attempt_lock effect_update_attempt attempt_bypass commit_ownership copy_without_authority
            stale_epoch copied_approval unconditional_terminal_success stale_executor
            unverified_effect_update additional_admission_predicate
        """.split(),
        "TestOperationExecutionInventoryRejectsUnknownMetadata": (),
        "TestOperationRecoveryDeadlineAndCancellationReachInFlightPoll": (),
        "TestOperationRecoveryDeferredDoesNotHideIndependentWork": (),
        "TestOperationRecoveryProtocolUnavailableWaitsForNextPass": (),
        "TestOperationRecoveryRejectedRowsDoNotHideIndependentWork": (),
        "TestOperationRecoveryRejectsUnboundedReviewReason": (),
        "TestOperationRecoveryStartsAndPollsAfterFailedCommit": (),
        "TestOperationRecoveryStopsAtRowLimitAndContinuesNextPass": (),
    },
    "internal/apps/kaname/api/internal_iam": {
        "TestConcurrentForceLogoutsKeepTheLaterCutoffAndItsAuthor": (),
        "TestForceLogoutRecoveryInterruptsAnAbandonedAdmissionWithoutChanges": (),
        "TestForceLogoutResolvesLostCommitReplyFromPrimary": ("full", "partial", "first-commit-refused"),
        "TestForceLogout_DeniesWhenNoSystemAdmin": (),
        "TestForceLogout_EndsOurOwnLoginSession": (),
        "TestForceLogout_FailedWriteLeavesTerminalErrorOperation": (),
        "TestForceLogout_NoLiveOwnSession_IsStillALogout": (),
        "TestForceLogout_NoTeardownWired_RefusesBeforeAnyWrite": (),
        "TestForceLogout_OperationIsPersistedAndCompletes": (),
        "TestForceLogout_OwnCutoffFails_NothingLandsAndNoPartialRecord": (),
        "TestForceLogout_OwnPartialOutcomeNotRecorded_NothingLands": (),
        "TestForceLogout_OwnPosture_EventIsLaidAfterTheTeardownInOneTransaction": (),
        "TestForceLogout_OwnRequestEndsAfterTheTeardown_PartialOutcomeStillLands": (
            "срок_кончился_на_отсечке", "срок_кончился_на_записи_события",
        ),
        "TestForceLogout_OwnRequestEndsBeforeTheCommit_TheCommitIsNotTheRequests": (),
        "TestForceLogout_OwnSessionTeardownFails_KeepsTheCutoffAndRecordsTheFailure": (),
        "TestForceLogout_OwnStatementCancelledBecauseTheRequestEnded_IsUnavailable": (),
        "TestForceLogout_OwnStoreRefusalBecauseTheContextEnded_IsUnavailable": (
            "отсечка_первой_транзакции_—_срок", "отсечка_первой_транзакции_—_отмена",
            "фиксация_частичного_исхода_—_срок",
        ),
        "TestForceLogout_OwnTeardownEndedByTheRequest_PartialOutcomeRunsOnItsOwnBoundedContext": (),
        "TestForceLogout_RejectsSpoofedBodyActor": (),
        "TestForceLogout_UnconfirmedRollbackStopsBeforePartialOutcome": (),
        "TestForceLogout_UnwiredOperationRepo_FailsClosed": (),
        "TestIntegration_ForceLogoutBlockedOnASessionRowLockAnswersWithinTheCallerBudget": (),
        "TestIntegration_ForceLogoutEndsOurOwnLoginSession": (),
        "TestIntegration_ForceLogoutRecordsHowManyOwnSessionsItEnded": (),
        "TestIntegration_ForceLogoutThenPasswordChangeEndsEachSessionOnce": (),
        "TestIntegration_ForceLogoutUnderTheCallerBudgetWithoutALockEndsTheSession": (),
        "TestIntegration_ForceLogoutWithASlowCutoffUnderTheCallerBudgetEndsTheSession": (),
        "TestIntegration_ForceLogoutWithNoLiveSessionRecordsZeroAsAnOutcome": (),
        "TestIntegration_PasswordChangeThenForceLogoutEndsEachSessionOnce": (),
    },
    "internal/apps/kaname/api/interactive_client": {
        "TestCommitClientKeepsConfirmedResultAfterHeartbeatStops": (
            "acknowledged", "confirmed_after_lost_reply", "unconfirmed", "request_canceled",
        ),
    },
    "internal/apps/kaname/api/module": {
        "TestModuleApplyOperationReceiptSurvivesCommitReplyLoss": (),
    },
    "internal/apps/kaname/shared": {
        "TestOperationCancelPublicOutcome": ("busy", "internal", "terminal", "missing"),
        "TestOperationCancel_ForeignAndMissingAreIndistinguishable": (),
        "TestAtomicCompletionKeepsExecutionHeartbeat": (),
        "TestConfirmOperationResultSurvivesLateHeartbeat": (),
        "TestConfirmOperationResultFollowsRequestCancellation": (),
        "TestConfirmOperationResultPreservesDeadlines": ("fixed_budget", "request_deadline", "caller_deadline"),
        "TestRunCredentialIssueResolvesCommitAfterHeartbeatStops": (
            "confirmed_receipt", "missing_receipt", "request_canceled",
        ),
        "TestOperationRollbackConfirmationAndDeadline": ("confirmed", "already-closed", "unconfirmed"),
        "TestOperationRollbackGuardPreservesConfirmedTerminal": (),
        "TestOperationWriteTxPreservesRollbackAcrossPanicAndCommit": """
            confirmed-body-failure body-failure-lost-rollback outside-operation
            panic-confirmed-rollback panic-lost-rollback confirmed-commit-rollback
            commit-result-to-terminal-check commit-and-rollback-unconfirmed
        """.split(),
    },
}

KEYS = {
    "cmd/migrator": {
        "TestOperationTransferGuardsMatchLauncher": (),
        "TestOperationTransferKeepsApprovalOnTheExactWriter": (),
        "TestOperationTransferReviewBindsPhaseScopeAndBoundary": (),
        "TestOperationTransferSourceRecoveryRequiresFreshReviewAndExactEndpoint": (),
        "TestOperationLiveTransferRequiresBothStandbysAndExactSuccessor": (
            "missing_second", "repeated_first", "different_successor", "changed_token",
        ),
        "TestOperationLiveTransferRejectsRestartAndLegacyReview": (),
        "TestOperationTransferReceiptModesAreExclusive": (),
        "TestOperationLiveTransferRequiresOwnerFlagsAndProofsBeforeConnecting": (
            "legacy_seal_still_requires_isolation", "legacy_rejects_live_flag",
            "live_rejects_legacy_flag", "live_rejects_restart_override",
            "live_seal_needs_owner", "live_seal_needs_review", "live_standby_needs_source_proof",
            "live_target_needs_both_proofs", "live_activate_needs_rejoined_source",
            "live_activate_needs_sole_successor",
        ),
        "TestOperationLiveTransferEndpointKeepsTLSHostVerification": (),
        "TestOperationWriterLiveTransferPostgreSQL": (
            "delivery-drain-retains-expired-claim",
            "delivery-drain-refuses-late-idle",
            "delivery-drain-bounds-slow-poll",
            "delivery-seal-refuses-legacy-claim-after-drain",
            "CancelOwned-refuses-confirmation-before-activation",
            "RecoverOperation-refuses-confirmation-before-activation",
            "CancelOwned-replay-before-activation", "CancelOwned-replay-after-activation",
            "CancelOwned-confirms-original-commit-on-successor",
            "RecoverOperation-confirms-original-commit-on-successor",
            "physical-restore-on-promoted-timeline",
        ),
        "TestOperationWriterTransferPostgreSQL": (
            "busy-operations", "busy-delivery_protocol", "outstanding-deliveries",
            "outstanding-deliveries/audit", "outstanding-deliveries/mail",
        ),
        "TestOperationWriterRestorePostgreSQL": (
            "logical-backup", "logical-backup/earlier-copy",
            "logical-backup/source-evidence-and-stale-review",
            "logical-backup/logical-attach-and-recover", "physical-backup",
        ),
    },
    PG_PACKAGE: {
        "TestAccessBindingOperationRollbackConfirmation": paths(("gen1-update", "legacy-delete"), ROLLBACK_CASES),
        "TestAccountDeleteOperationRollbackConfirmation": (
            *paths(("legacy", "prepared"), ROLLBACK_CASES), "legacy/commit",
        ),
        "TestAccountSuspensionExpiredOperationRollsBack": (),
        "TestAccountSuspensionLostCommitReply": (),
        "TestBindingOperationCancellationRollsBackMetadataAndReconcile": (),
        "TestBindingOperationLegacyWritersRecordCreationAndNoop": (),
        "TestClusterAdminOperationsCommitExactResults": (
            "protected", "direct-commit-reply-lost", "direct-rollback-reply-lost",
        ),
        "TestEnrolledSAKeyIssueProviderRefReplacementAndSADisableTrigger": (
            "provider-ref-commit-receipt", "mixed-version-replacement",
            *under("mixed-version-replacement", (
                "legacy-delete", "legacy-rollback", "expiry-after-legacy-rollback",
                "legacy-exchange", "lost-rollback-reply",
            )),
            "provider-ref-expiry-after-quota-wait",
            *under("provider-ref-expiry-after-quota-wait", (
                "issuer", "policy", "snapshot", "binding", "credential",
            )),
            "provider-ref-expiry-after-siem-wait",
            *under("provider-ref-expiry-after-siem-wait", ("expired", "live")),
        ),
        "TestIntegration_WorkloadFederationRawIssueExpiryAfterLock": (
            "issuer-after-service-account-lock", "policy-after-credential-lock",
            "snapshot-after-credential-lock", "credential-expiry-after-service-account-lock",
            "binding-expiry-after-credential-lock", "disabled-service-account",
            "live-replacement-after-credential-lock",
            "issuer-after-quota-lock", "policy-after-quota-lock", "snapshot-after-quota-lock",
            "credential-expiry-after-quota-lock", "binding-expiry-after-quota-lock",
            "live-replacement-after-quota-lock",
        ),
        "TestRawSAKeyIssueProviderRefCommitReceipt": (),
        "TestOrdinaryCredentialRevokeRetainsReceiptAfterCommitReplyLoss": ("user_token", "access_key", "sa_key"),
        "TestIntegration_WorkloadFederationExchangeRevokeLockOrder": (
            "exchange-first", "revoke-first", "mixed-version",
            *under("mixed-version", ("delete-then-revoke", "delete-then-replace",
                                     "delete-then-confirm-exchange", "rollback-then-revoke")),
        ),
        "TestEnrolledSAKeyIssueRequiresHeldGrantForForeignRegistry": (
            "prepared", "active", "full",
            *paths(("prepared", "active", "full"), ("secret", "keypair", "federated")),
            *CREDENTIAL_RECOVERY,
        ),
        "TestGrantDelegationOperationRollbackConfirmation": (
            *paths(("configured-create", "configured-update", "legacy-create", "legacy-update",
                    "legacy-revoke", "staged-revoke-without-executor"), ROLLBACK_CASES),
            "legacy-create/commit", "legacy-update/commit",
        ),
        "TestGrantDelegationOperationsCommitEffects": (),
        "TestGrantDelegationUpdateOperationTypedResultAfterCommit": (
            *paths(("legacy", "configured"), ("expansion", "no-op")),
        ),
        "TestInteractiveClientOperationCommitRollback": (),
        "TestInteractiveClientOperationLostCommitReply": (
            "original-request", "primary-verification-unavailable", "pod-stopped", "oauth-id-swapped",
        ),
        "TestInteractiveClientOperationRecoversAbandonedAdmission": ("before-claim", "after-claim-before-effect"),
        "TestInteractiveClientOperationRejectsSwapsAndReplay": (),
        "TestLoginMethodResetOperationExecution": ("access-keys", "compatible-second-factor"),
        "TestMapOperationAdmissionErr": (),
        "TestMirrorInstanceMigrationPreservesLegacyAdmissionAndTracksKeyChanges": (),
        "TestMirrorMetadataOperationBindsRegistration": (
            "ordinary-after-recreation", "protected-after-recreation", "removed", "legacy-admission",
            "same-registration-after-upsert",
        ),
        "TestOperationAdmissionPendingInteractiveClientCreate": (),
        "TestOperationAdmissionPendingRoleUpdate": (),
        "TestOperationCancelOwnedWaitsBeforeCheckout": (),
        "TestOperationCancelOwnedBusyProtocol": ("worker-canceled-is-not-an-owner-cancellation",),
        "TestOperationCancelOwnedReturnsConnectionsOnAccountLockWait": ("MaxConns1", "MaxConns2"),
        "TestOperationCancelOwnedCommitConfirmation": (
            "confirmed-rollback", "disconnect-before-commit-and-another-replica-cancels",
            "committed", "identical-operation-rewrite", "identical-admission-rewrite",
            "new-approved-epoch", "new-attachment", "verification-unavailable",
            "already-canceled", "owner-session-ended",
        ),
        "TestOperationBootstrapMigration": """
            owner_can_migrate_without_a_witness
            plain_up_cannot_bind_a_started_proof_and_retirement_survives_reapplication
            created started_without_an_initializer previously_migrated logical_restore database_mismatch
            no_creation_id invalid_creation_id old_target unpopulated_origin same-name_ordinary_view
            same-name_materialized_copy update_trigger rewrite_rule inheritance generated_column
            foreign_table_grant foreign_column_grant same-name_schema_owned_by_a_different_login
        """.split(),
        "TestOperationCommitWitnessContinuity": (
            "unapproved", "other-source", "restarted-source", "same-timeline-restart", "missing-target", "other-generation",
            "other-writer", "different-xid8", "changed-rows",
        ),
        "TestOperationExecutionAccountDeleteOwnerCancellation": (),
        "TestOperationExecutionApprovedPredecessor": (
            "source-without-receipt", "pending-before-wal-flush", "pending-after-wal-flush",
            "other-primary", "reversed-timelines", "physical-restore",
        ),
        "TestOperationExecutionAttempts": """
            concurrent-claim-and-exact-id two-first-claims-of-one-invocation canceled-claim-does-not-acquire
            lost-claim-and-renew-replies renewal-cap-and-expiry-after-lock-wait
            atomic-effect-rollback-and-no-bare-success foreign-stale-and-locked-attempt-cannot-apply
            lost-effect-commit-reply-witness-wins releases-single-connection-before-work
            lost-first-claim-cannot-adopt-new-epoch
        """.split(),
        "TestOperationExecutionConfirmsExactCancellation": (),
        "TestOperationExecutionHeartbeatRejectsOtherClosures": (
            "review-without-seal", "isolated-seal", "expired", "other-token", "terminal", "cancelled", "other-epoch",
        ),
        "TestOperationExecutionOrigin": (),
        "TestOperationExecutionOwnerCancellation": """
            owner-cancels-active-attempt shared-principal-cannot-cancel-own-receipt
            cancel-wins-while-effect-transaction-is-open effect-wins-while-cancel-waits
            direct-cancel-active-attempt legacy-and-review-are-protected legacy-and-review-are-protected/legacy
            legacy-and-review-are-protected/review partial-cutoff-is-protected
        """.split(),
        "TestOperationExecutionRetainsClaimAuthority": ("epoch", "instance"),
        "TestOperationRecovery_DisconnectBeforeCommit": (),
        "TestOperationRecoveryPostgresSeverity": (
            "localized", "legacy", "conflict", "fatal", "missing", "driver-rollback", "lost-reply",
        ),
        "TestOperationRecovery_LegacyCreationWitness": (),
        "TestOperationRecovery_LostCommitReply": (
            "interrupted", "applied", "partial", "review", "another-write-of-the-same-result",
            "another-primary-epoch", "missing", "verification-unavailable",
        ),
        "TestOperationRecovery_OutcomeAndQueueProgress": (
            "applied", "cutoff", "bad-cutoff", "missing-target", "jti-only", "unknown-field", "unreviewed-url",
        ),
        "TestOperationRecovery_PermanentRowFailureDoesNotStarveTheQueue": (),
        "TestOperationRecovery_SingleConnectionReplicas": ("max-conns-1", "max-conns-2"),
        "TestOperationRevocationResumeAfterCutoff": """
            resume changed-roster changed-trust corrupt-jti missing-proof absent-expiry expired
            later-lawful-command busy-jti other-subject deferred-refusal
        """.split(),
        "TestOperationTarget_AdmissionIsAtomic": (
            "internal_machine_has_no_public_receipt", "account_login_cannot_submit_a_signed_global_user_command",
        ),
        "TestOperationTarget_FullProjectChange": ("update-and-no-op", "delete"),
        "TestOperationTarget_ListBeforePagingAndScopeOnEveryRequest": (),
        "TestOperationTarget_OrphanMustNotGuessProjectOutcome": under(
            "type.googleapis.com", ("kaname.cloud.iam.v1.UpdateProjectMetadata",
                                    "kaname.cloud.iam.v1.DeleteProjectMetadata"),
        ),
        "TestOperationTarget_ProjectChangeCommitAndCancellation": (),
        "TestOperationTarget_ProjectChangeExpiredBeforeEffect": (),
        "TestOperationTarget_ProjectChangeRejectsReplacement": ("update", "delete"),
        "TestOperationTimeline_LostWALPreservesUncertainty": (),
        "TestOperationWriteOpenRollbackConfirmation": ROLLBACK_CASES,
        "TestPreparedOperationPanicRespectsRollbackConfirmation": ROLLBACK_CASES,
        "TestRevokeAdmittedIntentRejectsOperationAndJTISubstitution": (),
        "TestRevokeLostCommitCannotAdoptNewEpoch": ("cutoff", "jti"),
        "TestRevokeRPCConfirmedJTIRefusalSurvivesCancellation": (),
        "TestRevokeRPCConfirmsLostPartialReceipt": ("exact", "different_epoch", "different_phase", "different_code"),
        "TestRevokeRPCConflictAfterCutoffDoesNotRecommendRepeatingTheCommand": ("statement", "commit"),
        "TestRevokeRPCCutoffRequiresConfirmedRollback": ("bulk-confirmed", "bulk-lost", "dual-confirmed", "dual-lost"),
        "TestRevokeRPCPersistsExactOutcomesOnPostgres": ("jti", "bulk", "dual"),
        "TestRevokeRPCPublishesPartialReceiptWhenJTICommitRollsBack": (),
        "TestRevokeRPCResolvesLostCommitRepliesOnPrimary": ("jti_only", "cutoff_only", "dual_cutoff", "dual_jti"),
        "TestRevokeRPCUnwrittenPartialReceiptCanRecoverJTI": (),
        "TestRevokeReceiptsSurviveALaterRevocationOfTheSameSubjectAndJTI": (),
        "TestSignedUserUnblockOperationExecution": ("Gen1", "FULL"),
        "TestUserTokenIssueRPCEnrolledFullWriterCommitsAndRefusesFallback": CREDENTIAL_RECOVERY,
    },
}
HALVES = {"entry": ENTRY, "keys": KEYS}


class VerificationError(Exception):
    """A required test did not have a complete, successful run."""


def selection(packages):
    names = sorted({name for tests in packages.values() for name in tests})
    return ("^(" + "|".join(names) + ")$", *("./" + package for package in packages))


def unique_fields(pairs):
    event = dict(pairs)
    if len(event) != len(pairs):
        raise ValueError("duplicate JSON field")
    return event


def verify_go_results(lines, packages):
    expected = {
        f"{MODULE}/{package}": set(tests) | {
            f"{test}/{case}" for test, subtests in tests.items() for case in subtests
        }
        for package, tests in packages.items()
    }
    started, completed = set(), set()
    running = {package: set() for package in expected}
    passed = {package: set() for package in expected}
    launcher_diagnostics = []
    transfer_locations = {}

    for number, line in enumerate(lines, start=1):
        try:
            event = json.loads(line, object_pairs_hook=unique_fields)
        except (ValueError, RecursionError):
            raise VerificationError(f"line {number}: invalid JSON event") from None
        if not isinstance(event, dict):
            raise VerificationError(f"line {number}: expected a JSON object")
        package = event.get("Package")
        if not isinstance(package, str) or package not in expected or package in completed:
            raise VerificationError(f"line {number}: unexpected package event")

        action = event.get("Action")
        test = event.get("Test")
        if action == "start" and "Test" not in event and package not in started:
            started.add(package)
            continue
        if package not in started:
            raise VerificationError(f"line {number}: expected package start")

        if "Test" in event and (not isinstance(test, str) or test.split("/", 1)[0] not in expected[package]):
            raise VerificationError(f"line {number}: unexpected test name")
        target = test if test in expected[package] else ("child case" if test else "package")
        launcher_run = (
            package == f"{MODULE}/cmd/migrator" and test == LAUNCHER_FROM_210
            and test in running[package]
        )
        transfer_run = (
            package == f"{MODULE}/cmd/migrator" and test in running[package]
            and test in expected[package] and test.startswith(TRANSFER_DRAIN_PREFIX)
        )
        if action in ("fail", "skip"):
            message = f"{package}: {target} reported {action}"
            if action == "fail" and launcher_run and launcher_diagnostics:
                message += "\n" + "\n".join(launcher_diagnostics)
            if action == "fail" and transfer_run and test in transfer_locations:
                message += "\ntransfer assertion at " + transfer_locations[test]
            raise VerificationError(message)
        if action == "output":
            output = event.get("Output")
            if transfer_run and test not in transfer_locations and isinstance(output, str):
                match = TRANSFER_ASSERTION.fullmatch(output)
                if match:
                    transfer_locations[test] = match[1]
            if launcher_run and len(launcher_diagnostics) < LAUNCHER_DIAGNOSTIC_LIMIT and isinstance(output, str):
                match = LAUNCHER_DIAGNOSTIC.fullmatch(output)
                if match:
                    launcher_diagnostics.append(match[1])
            continue
        if action == "pass" and test is None and not running[package]:
            completed.add(package)
            continue
        if test is None:
            raise VerificationError(f"line {number}: unexpected package action")

        parent = test.rpartition("/")[0]
        while parent:
            if parent in expected[package] and parent not in running[package]:
                raise VerificationError(f"line {number}: enclosing case has no active run")
            parent = parent.rpartition("/")[0]

        if action == "run" and test not in running[package] and test not in passed[package]:
            running[package].add(test)
        elif action == "pass" and test in running[package]:
            running[package].remove(test)
            passed[package].add(test)
        elif action not in ("cont", "pause") or test not in running[package]:
            raise VerificationError(f"line {number}: unexpected action for {target}")

    for package, cases in expected.items():
        missing = cases - passed[package]
        if missing:
            raise VerificationError(f"{package}: {len(missing)} cases missing a run/pass, first is {min(missing)}")
        if package not in completed:
            raise VerificationError(f"{package}: missing package completion")
    return sum(len(cases) for cases in expected.values())


def verify_credential_log(lines):
    expected = {CREDENTIAL_DELIVERY, *under(CREDENTIAL_DELIVERY, CREDENTIAL_DELIVERY_CASES)}
    passed = set()
    verdict = re.compile(r"^\s*--- (PASS|FAIL|SKIP): (\S+) \(")
    for line in lines:
        match = verdict.match(line)
        if not match or match[2].split("/", 1)[0] != CREDENTIAL_DELIVERY:
            continue
        action, test = match.groups()
        if action != "PASS" or test in passed:
            raise VerificationError("credential delivery has a failed, skipped or repeated case")
        passed.add(test)
    missing = expected - passed
    if missing:
        raise VerificationError(f"credential delivery is missing PASS for {min(missing)}")
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--select", choices=HALVES)
    mode.add_argument("--verify", choices=HALVES)
    mode.add_argument("--credential-log", type=Path)
    args = parser.parse_args()
    if args.select:
        print(*selection(HALVES[args.select]), sep="\n")
        return 0

    try:
        if args.credential_log:
            with args.credential_log.open(encoding="utf-8") as log:
                count = verify_credential_log(log)
        else:
            count = verify_go_results(sys.stdin.buffer, HALVES[args.verify])
    except VerificationError as exc:
        print(f"Operation recovery checks failed: {exc}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError):
        print("Operation recovery checks failed: could not read test results", file=sys.stderr)
        return 1

    print(f"Operation recovery: {count} required cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
