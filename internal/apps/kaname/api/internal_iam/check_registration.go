// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"regexp"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

var registrationDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// RegistrationReadAuthorizer resolves a Project grant from a verified direct
// mTLS peer. The Account comes from installation policy, never from the caller.
type RegistrationReadAuthorizer interface {
	AuthorizeRegistrationRead(ctx context.Context, projectID string) (accountID string, allowed bool)
}

func (h *Handler) WithRegistrationReader(reader kaname.RegistrationSnapshotReader, access RegistrationReadAuthorizer) *Handler {
	h.registrationReader = reader
	h.registrationReadAccess = access
	return h
}

// CheckRegistration returns only an exact, scoped registry comparison.
func (h *Handler) CheckRegistration(ctx context.Context, req *iamv1.CheckRegistrationRequest) (*iamv1.CheckRegistrationResponse, error) {
	if h.registrationReadAccess == nil {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	account, allowed := h.registrationReadAccess.AuthorizeRegistrationRead(ctx, req.GetProjectId())
	if !allowed || account == "" || req.GetAccountId() != "" && req.GetAccountId() != account {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	query, ok := registrationRead(req, account)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid registration query")
	}
	if h.registrationReader == nil {
		return registrationUnavailable(), nil
	}
	result, err := h.registrationReader.ReadRegistrationSnapshot(ctx, query)
	if err != nil {
		return registrationUnavailable(), nil
	}
	return registrationResponse(query, result), nil
}

func registrationRead(req *iamv1.CheckRegistrationRequest, account string) (kaname.RegistrationRead, bool) {
	target, validObject := kaname.ParseRegistrationTarget(req.GetObject())
	project, validProject := kaname.NewRegistrationTarget("project", req.GetProjectId())
	owner, validAccount := kaname.NewRegistrationTarget("account", account)
	if !validObject || !validProject || !validAccount || target.Type == "account" || req.GetModelRevision() <= 0 ||
		!registrationDigest.MatchString(req.GetModelDigest()) || req.GetTraceId() == "" || len(req.GetTraceId()) > 128 {
		return kaname.RegistrationRead{}, false
	}
	query := kaname.RegistrationRead{Target: target, AccountID: account, ProjectID: project.ID,
		Model: kaname.RegistrationModelPin{Revision: req.GetModelRevision(), Digest: req.GetModelDigest()}}
	if target.Type == "project" {
		if target != project || req.GetAccountId() != "" || len(req.GetAncestors()) != 0 || req.GetSourceVersion() != nil {
			return kaname.RegistrationRead{}, false
		}
		query.Ancestors = []kaname.RegistrationTarget{owner}
		return query, true
	}
	version := req.GetSourceVersion()
	ancestors := req.GetAncestors()
	types := target.AncestorTypes()
	if req.GetAccountId() != account || len(ancestors) != len(types) || version == nil || version.CheckValid() != nil ||
		version.GetNanos() != 0 || !version.AsTime().After(time.Time{}) {
		return kaname.RegistrationRead{}, false
	}
	query.SourceVersion = version.AsTime()
	query.Ancestors = make([]kaname.RegistrationTarget, len(types))
	for i, raw := range ancestors {
		ancestor, valid := kaname.ParseRegistrationTarget(raw)
		if !valid || ancestor.Type != types[i] {
			return kaname.RegistrationRead{}, false
		}
		query.Ancestors[i] = ancestor
	}
	return query, query.Ancestors[len(types)-2] == project && query.Ancestors[len(types)-1] == owner
}

func registrationUnavailable() *iamv1.CheckRegistrationResponse {
	return &iamv1.CheckRegistrationResponse{Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE}
}

func registrationResponse(query kaname.RegistrationRead, result kaname.RegistrationReadResult) *iamv1.CheckRegistrationResponse {
	switch result.Outcome {
	case kaname.RegistrationMissingOrMismatch:
		return &iamv1.CheckRegistrationResponse{Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH}
	case kaname.RegistrationPermissionDenied:
		return &iamv1.CheckRegistrationResponse{Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_PERMISSION_DENIED}
	case kaname.RegistrationConfirmed, kaname.RegistrationNeverRegistered:
	default:
		return registrationUnavailable()
	}
	snapshot := result.Snapshot
	if snapshot == nil || snapshot.Target != query.Target || snapshot.AccountID != query.AccountID ||
		snapshot.ProjectID != query.ProjectID || snapshot.Model != query.Model || snapshot.ObservedAt.IsZero() ||
		!snapshot.SourceVersion.Equal(query.SourceVersion) || !slices.Equal(snapshot.Ancestors, query.Ancestors) {
		return registrationUnavailable()
	}
	outcome := iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED
	if result.Outcome == kaname.RegistrationNeverRegistered {
		if snapshot.Active || !snapshot.HistoryComplete || (query.Target.Type != "iori_secret" && query.Target.Type != "iori_config") {
			return registrationUnavailable()
		}
		outcome = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_NEVER_REGISTERED
	} else if !snapshot.Active || query.Target.Type != "project" && !snapshot.HistoryComplete {
		return registrationUnavailable()
	}
	observedAt := timestamppb.New(snapshot.ObservedAt)
	if observedAt.CheckValid() != nil {
		return registrationUnavailable()
	}
	var sourceVersion *timestamppb.Timestamp
	if !snapshot.SourceVersion.IsZero() {
		sourceVersion = timestamppb.New(snapshot.SourceVersion)
	}
	ancestors := make([]string, len(snapshot.Ancestors))
	for i, ancestor := range snapshot.Ancestors {
		ancestors[i] = ancestor.String()
	}
	return &iamv1.CheckRegistrationResponse{Outcome: outcome, Snapshot: &iamv1.RegistrationSnapshot{
		Object: snapshot.Target.String(), AccountId: snapshot.AccountID, ProjectId: snapshot.ProjectID,
		Ancestors: ancestors, SourceVersion: sourceVersion, ModelRevision: snapshot.Model.Revision,
		ModelDigest: snapshot.Model.Digest, ObservedAt: observedAt, Active: snapshot.Active, HistoryComplete: snapshot.HistoryComplete,
	}}
}
