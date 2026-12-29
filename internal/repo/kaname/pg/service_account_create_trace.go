// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"log/slog"
)

type serviceAccountCreatePhase string

const (
	saCreateWaitSnapshotWriters     serviceAccountCreatePhase = "wait-snapshot-writers"
	saCreateReservePolicyDiscovery  serviceAccountCreatePhase = "reserve-policy-discovery"
	saCreateOpenDiscovery           serviceAccountCreatePhase = "open-discovery"
	saCreateCaptureCensus           serviceAccountCreatePhase = "capture-census"
	saCreatePrepareReview           serviceAccountCreatePhase = "prepare-review"
	saCreateSealSources             serviceAccountCreatePhase = "seal-sources"
	saCreateCloseDiscovery          serviceAccountCreatePhase = "close-discovery"
	saCreateOpenWriter              serviceAccountCreatePhase = "open-writer"
	saCreateValidateIntent          serviceAccountCreatePhase = "validate-intent"
	saCreateSignedEntry             serviceAccountCreatePhase = "signed-entry"
	saCreateHoldPolicy              serviceAccountCreatePhase = "hold-policy"
	saCreatePrewait                 serviceAccountCreatePhase = "prewait"
	saCreatePrepareSourceRecheck    serviceAccountCreatePhase = "prepare-source-recheck"
	saCreateRecheckSources          serviceAccountCreatePhase = "recheck-sources"
	saCreateRecheckRoleProjections  serviceAccountCreatePhase = "recheck-role-projections"
	saCreateRecheckProducerReceipts serviceAccountCreatePhase = "recheck-producer-receipts"
	saCreateRefreshPolicy           serviceAccountCreatePhase = "refresh-policy"
	saCreateBindSources             serviceAccountCreatePhase = "bind-sources"
	saCreateRequireActiveEffect     serviceAccountCreatePhase = "require-active-effect"
	saCreateAuthorize               serviceAccountCreatePhase = "authorize"
	saCreateApply                   serviceAccountCreatePhase = "apply"
	saCreateRecordEffect            serviceAccountCreatePhase = "record-effect"
)

const serviceAccountCreateExhausted = "service account create exhausted transaction attempts"

func startServiceAccountCreateTrace(ctx context.Context) (context.Context, *preparedAttemptTrace) {
	if !slog.Default().Enabled(ctx, slog.LevelWarn) {
		return ctx, nil
	}
	trace := &preparedAttemptTrace{message: serviceAccountCreateExhausted, classify: classifyServiceAccountCreateAttempt}
	return context.WithValue(ctx, preparedAttemptTraceKey{}, trace), trace
}

func noteServiceAccountCreatePhase(ctx context.Context, phase serviceAccountCreatePhase) {
	if trace := preparedAttemptTraceFromContext(ctx); trace != nil && trace.message == serviceAccountCreateExhausted {
		trace.notePhase(string(phase))
	}
}

func classifyServiceAccountCreateAttempt(err error) (sqlstate, source string) {
	return classifyPreparedCreateAttempt(err, serviceAccountCreateSerializationSource)
}

func serviceAccountCreateSerializationSource(message string) string {
	switch message {
	case "native service account prepared entry changed":
		return "prepared-entry-changed"
	case "native service account creation registration writer busy":
		return "registration-writer-busy"
	case "native service account creation keys busy":
		return "creation-keys-busy"
	case "native service account creation event keys changed":
		return "event-keys-changed"
	case "native service account creation changed while preparing":
		return "prewait-changed"
	case "native service account creation insert image differs":
		return "insert-image-changed"
	case "native service account creation quota image differs":
		return "quota-image-changed"
	}
	return ""
}
