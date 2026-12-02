// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

// PrepareLifecycleGrantee creates a setup recipient before the delegated grant's
// Operation census. A rolled-back first Operation stays in that full baseline.
func (w *Wire) PrepareLifecycleGrantee(ctx context.Context, operator *VerifiedOperator, accountID, name string) (Operation, error) {
	if operator == nil || operator.Bearer() == "" {
		return Operation{}, errors.New("delegated grantee setup requires a verified operator")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	body := map[string]string{"accountId": accountID, "name": name}
	first, firstRecipient, err := w.createLifecycleGrantee(ctx, operator.Bearer(), body, "", "")
	var terminal *terminalOperationError
	if !errors.As(err, &terminal) || !terminal.polled || !first.Done ||
		first.Error == nil || first.Error.Code != int(codes.Aborted) || len(first.Response) != 0 ||
		first.Error.Message != iamerr.SerializationConflictTerminalText {
		return first, err
	}
	if err := ctx.Err(); err != nil {
		return Operation{}, err
	}
	second, _, err := w.createLifecycleGrantee(ctx, operator.Bearer(), body, first.ID, firstRecipient)
	return second, err
}

func (w *Wire) createLifecycleGrantee(ctx context.Context, bearer string, body map[string]string, previousOperation, previousRecipient string) (Operation, string, error) {
	var pending Operation
	code, err := w.JSON(ctx, http.MethodPost, "/iam/v1/serviceAccounts", bearer, body, &pending)
	if err != nil {
		return Operation{}, "", err
	}
	if code != http.StatusOK {
		return Operation{}, "", fmt.Errorf("delegated grantee creation returned HTTP %d", code)
	}
	if !ids.IsValid(pending.ID, domain.PrefixOperationIAM) || pending.Done || pending.Error != nil || len(pending.Response) != 0 {
		return Operation{}, "", errors.New("delegated grantee creation did not return a pending Operation")
	}
	accountID := body["accountId"]
	id, err := lifecycleGranteeMetadata(pending, accountID)
	if err != nil {
		return Operation{}, "", err
	}
	if pending.ID == previousOperation || id == previousRecipient {
		return Operation{}, "", errors.New("delegated grantee retry reused an Operation or recipient ID")
	}
	op, err := w.AwaitOperation(ctx, bearer, pending)
	if ctx.Err() != nil {
		return Operation{}, "", ctx.Err()
	}
	if !op.Done {
		return Operation{}, "", err
	}
	if idAtCompletion, metaErr := lifecycleGranteeMetadata(op, accountID); metaErr != nil || idAtCompletion != id {
		return Operation{}, "", errors.New("delegated grantee Operation metadata changed")
	}
	if err == nil {
		var payload anypb.Any
		var recipient iamv1.ServiceAccount
		if protojson.Unmarshal(op.Response, &payload) != nil || payload.UnmarshalTo(&recipient) != nil ||
			recipient.GetId() != id || recipient.GetAccountId() != accountID || recipient.GetName() != body["name"] {
			return Operation{}, "", errors.New("delegated grantee response differs from the accepted creation")
		}
	}
	return op, id, err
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
