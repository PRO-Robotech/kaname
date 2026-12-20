// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// GranteeCreation keeps the recipient ID separate from the public Operation. When a
// rollback was retried, the native test can verify both IDs against PRIMARY.
type GranteeCreation struct {
	Operation
	RecipientID, PreviousOperationID string
}

func noOperationMetadata(op Operation) bool {
	return len(op.Metadata) == 0 || string(op.Metadata) == "null"
}

func confirmedNotApplied(op Operation, err error) bool {
	var terminal *terminalOperationError
	return errors.As(err, &terminal) && terminal.polled && op.Done && op.ID != "" &&
		op.Error != nil && op.Error.Code == int(codes.Aborted) && len(op.Response) == 0 &&
		len(op.Error.Details) == 0 && noOperationMetadata(op) &&
		op.Error.Message == iamerr.SerializationConflictTerminalText
}

// PrepareLifecycleGrantee creates a setup recipient before the delegated grant's
// Operation census. A rolled-back first Operation stays in that full baseline.
func (w *Wire) PrepareLifecycleGrantee(ctx context.Context, operator *VerifiedOperator, accountID, name string) (GranteeCreation, error) {
	if operator == nil || operator.Bearer() == "" {
		return GranteeCreation{}, errors.New("delegated grantee setup requires a verified operator")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	body := map[string]string{"accountId": accountID, "name": name}
	op, err := w.createLifecycleGrantee(ctx, operator.Bearer(), body, "")
	var previous string
	if confirmedNotApplied(op, err) {
		if err := ctx.Err(); err != nil {
			return GranteeCreation{}, err
		}
		previous = op.ID
		op, err = w.createLifecycleGrantee(ctx, operator.Bearer(), body, previous)
	}
	result := GranteeCreation{Operation: op, PreviousOperationID: previous}
	if err == nil {
		result.RecipientID, err = w.createdServiceAccountID(ctx, operator.Bearer(), op, accountID, name)
	}
	return result, err
}

func (w *Wire) createLifecycleGrantee(ctx context.Context, bearer string, body map[string]string, previous string) (Operation, error) {
	var pending Operation
	code, err := w.JSON(ctx, http.MethodPost, "/iam/v1/serviceAccounts", bearer, body, &pending)
	if err != nil {
		return Operation{}, err
	}
	if code != http.StatusOK {
		return Operation{}, fmt.Errorf("delegated grantee creation returned HTTP %d", code)
	}
	if !ids.IsValid(pending.ID, domain.PrefixOperationIAM) || pending.Done || pending.Error != nil || len(pending.Response) != 0 || !noOperationMetadata(pending) {
		return Operation{}, errors.New("delegated grantee creation did not return a pending Operation without metadata")
	}
	if pending.ID == previous {
		return Operation{}, errors.New("delegated grantee retry reused an Operation ID")
	}
	op, err := w.AwaitOperation(ctx, bearer, pending)
	if ctx.Err() != nil {
		return Operation{}, ctx.Err()
	}
	return op, err
}

// A human with current read access can receive a typed result. When only
// the receipt is visible, a name match is insufficient. Verify the exact
// Create in the candidate's live, author-scoped history before using its ID.
func (w *Wire) createdServiceAccountID(ctx context.Context, bearer string, op Operation, accountID, name string) (string, error) {
	var payload anypb.Any
	if !op.Done || op.Error != nil || op.ID == "" || protojson.Unmarshal(op.Response, &payload) != nil {
		return "", errors.New("invalid service account creation result")
	}
	if payload.MessageIs(&iamv1.ServiceAccount{}) {
		id, err := lifecycleGranteeMetadata(op, accountID)
		if err != nil {
			return "", err
		}
		var recipient iamv1.ServiceAccount
		if payload.UnmarshalTo(&recipient) != nil || recipient.Id != id || recipient.AccountId != accountID || recipient.Name != name {
			return "", errors.New("service account response differs from the accepted creation")
		}
		return id, nil
	}
	if !noOperationMetadata(op) || payload.UnmarshalTo(&emptypb.Empty{}) != nil {
		return "", errors.New("unexpected service account receipt")
	}
	const root = "/iam/v1/serviceAccounts"
	query := url.Values{"accountId": {accountID}, "filter": {fmt.Sprintf("name=%q", name)}, "pageSize": {"100"}}
	var list struct {
		ServiceAccounts []struct{ ID, AccountID, Name string }
		NextPageToken   string
	}
	code, err := w.JSON(ctx, http.MethodGet, root+"?"+query.Encode(), bearer, nil, &list)
	if err != nil || code != http.StatusOK || list.NextPageToken != "" || len(list.ServiceAccounts) != 1 {
		return "", errors.New("service account list did not identify one candidate")
	}
	candidate := list.ServiceAccounts[0]
	if candidate.AccountID != accountID || candidate.Name != name || !ids.IsValid(candidate.ID, domain.PrefixServiceAccount) {
		return "", errors.New("service account candidate differs from the request")
	}
	var history struct {
		Operations []struct {
			Operation
			Description string
		}
		NextPageToken string
	}
	code, err = w.JSON(ctx, http.MethodGet, root+"/"+candidate.ID+"/operations?pageSize=100", bearer, nil, &history)
	if err != nil || code != http.StatusOK || history.NextPageToken != "" {
		return "", errors.New("incomplete service account history")
	}
	matched := false
	for _, row := range history.Operations {
		if row.ID != op.ID {
			continue
		}
		if matched || row.Description != "Create" || !row.Done || row.Error != nil || !noOperationMetadata(row.Operation) ||
			protojson.Unmarshal(row.Response, &payload) != nil || payload.UnmarshalTo(&emptypb.Empty{}) != nil {
			return "", errors.New("invalid service account creation history")
		}
		matched = true
	}
	if !matched {
		return "", errors.New("creation missing in service account history")
	}
	return candidate.ID, nil
}

func lifecycleGranteeMetadata(op Operation, accountID string) (string, error) {
	var payload anypb.Any
	var metadata iamv1.CreateServiceAccountMetadata
	if protojson.Unmarshal(op.Metadata, &payload) != nil || payload.UnmarshalTo(&metadata) != nil ||
		metadata.GetAccountId() != accountID || !ids.IsValid(metadata.GetServiceAccountId(), domain.PrefixServiceAccount) {
		return "", errors.New("delegated grantee Operation lacks matching creation metadata")
	}
	return metadata.GetServiceAccountId(), nil
}
