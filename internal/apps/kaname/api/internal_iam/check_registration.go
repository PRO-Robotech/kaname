// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

var (
	registrationModelDigest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	registrationModelType   = regexp.MustCompile("^[a-z][a-z0-9_]*$")
)

func parseRegistrationTarget(value string) (kaname.RegistrationTarget, bool) {
	if len(value) > 16384 || !utf8.ValidString(value) || validateRelationString("object", value) != nil {
		return kaname.RegistrationTarget{}, false
	}
	kind, id, _ := strings.Cut(value, ":")
	if !registrationModelType.MatchString(kind) || id == "*" || strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return kaname.RegistrationTarget{}, false
	}
	return kaname.RegistrationTarget{Type: kind, ID: id}, true
}

func (h *Handler) WithRegistrationReader(reader kaname.RegistrationSnapshotReader) *Handler {
	h.registrationReader = reader
	return h
}

func (h *Handler) CheckRegistration(ctx context.Context, req *iamv1.CheckRegistrationRequest) (*iamv1.CheckRegistrationResponse, error) {
	caller, ok := h.modules.FromContext(ctx)
	if !ok || caller.CatalogModule == "" ||
		(caller.Profile != moduleidentity.ProfileModuleWriter &&
			(caller.Profile != moduleidentity.ProfileRegistrationReader || caller.RegistrationReaderID == "")) {
		return nil, status.Error(codes.PermissionDenied, "permission denied")
	}
	query, ok := registrationRead(req)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid registration query")
	}
	if h.registrationReader == nil {
		return unavailableRegistration(), nil
	}
	query.Service, query.Module, query.ReaderID = caller.Service, caller.CatalogModule, caller.RegistrationReaderID
	snapshot, err := h.registrationReader.ReadRegistrationSnapshot(ctx, query)
	if err != nil || ctx.Err() != nil {
		return unavailableRegistration(), nil
	}
	if snapshot == nil {
		return &iamv1.CheckRegistrationResponse{
			Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH,
		}, nil
	}
	return registrationResponse(query, snapshot), nil
}

func registrationRead(req *iamv1.CheckRegistrationRequest) (kaname.RegistrationRead, bool) {
	target, valid := parseRegistrationTarget(req.GetObject())
	project, validProject := parseRegistrationTarget("project:" + req.GetProjectId())
	if !valid || !validProject || target.Type == "account" || grantcapability.IsInternalObjectType(target.Type) ||
		req.GetTraceId() == "" || len(req.GetTraceId()) > 128 || req.GetModelRevision() <= 0 ||
		!registrationModelDigest.MatchString(req.GetModelDigest()) {
		return kaname.RegistrationRead{}, false
	}
	query := kaname.RegistrationRead{
		Target: target, ProjectID: project.ID,
		Model: kaname.RegistrationModelPin{Revision: req.GetModelRevision(), Digest: req.GetModelDigest()},
	}
	ancestors := req.GetAncestors()
	version := req.GetSourceVersion()
	if target.Type == "project" {
		return query, target == project && req.GetAccountId() == "" && len(ancestors) == 0 && version == nil
	}
	account, validAccount := parseRegistrationTarget("account:" + req.GetAccountId())
	if !validAccount || len(ancestors) < 2 || len(ancestors) > hierarchy.MaxStoredParentLinks ||
		version == nil || version.CheckValid() != nil || version.GetNanos()%int32(time.Microsecond) != 0 || !version.AsTime().After(time.Time{}) ||
		ancestors[len(ancestors)-2] != project.String() || ancestors[len(ancestors)-1] != account.String() {
		return kaname.RegistrationRead{}, false
	}
	query.AccountID, query.Version = account.ID, version.AsTime()
	query.Ancestors = make([]kaname.RegistrationTarget, len(ancestors))
	seen := map[kaname.RegistrationTarget]bool{target: true}
	for i, value := range ancestors {
		ancestor, ok := parseRegistrationTarget(value)
		if !ok || seen[ancestor] || grantcapability.IsInternalObjectType(ancestor.Type) ||
			i < len(ancestors)-2 && (ancestor.Type == "project" || ancestor.Type == "account") {
			return kaname.RegistrationRead{}, false
		}
		seen[ancestor] = true
		query.Ancestors[i] = ancestor
	}
	return query, true
}

func registrationResponse(query kaname.RegistrationRead, snapshot *kaname.RegistrationSnapshot) *iamv1.CheckRegistrationResponse {
	account, valid := parseRegistrationTarget("account:" + snapshot.AccountID)
	if !valid || snapshot.Target != query.Target || snapshot.ProjectID != query.ProjectID || snapshot.Model != query.Model ||
		snapshot.ObservedAt.IsZero() || !snapshot.Version.Equal(query.Version) {
		return unavailableRegistration()
	}
	if query.Target.Type == "project" {
		if len(snapshot.Ancestors) != 1 || snapshot.Ancestors[0] != account {
			return unavailableRegistration()
		}
	} else if snapshot.AccountID != query.AccountID || !slices.Equal(snapshot.Ancestors, query.Ancestors) {
		return unavailableRegistration()
	}
	observedAt := timestamppb.New(snapshot.ObservedAt)
	if observedAt.CheckValid() != nil {
		return unavailableRegistration()
	}
	result := &iamv1.RegistrationSnapshot{
		Object: snapshot.Target.String(), AccountId: snapshot.AccountID, ProjectId: snapshot.ProjectID,
		ModelRevision: snapshot.Model.Revision, ModelDigest: snapshot.Model.Digest, ObservedAt: observedAt, Active: true,
	}
	for _, ancestor := range snapshot.Ancestors {
		result.Ancestors = append(result.Ancestors, ancestor.String())
	}
	if !snapshot.Version.IsZero() {
		result.SourceVersion = timestamppb.New(snapshot.Version)
	}
	return &iamv1.CheckRegistrationResponse{
		Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED, Snapshot: result,
	}
}

func unavailableRegistration() *iamv1.CheckRegistrationResponse {
	return &iamv1.CheckRegistrationResponse{Outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE}
}
