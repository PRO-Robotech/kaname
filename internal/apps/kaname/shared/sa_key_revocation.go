// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// SAKeyRevocationReceipt uses the timestamp of the successful removal.
// Both writers must persist this exact response with the audit row (CVR-05).
func SAKeyRevocationReceipt(keyID domain.SAOAuthClientID, revokedAt time.Time) (*anypb.Any, error) {
	return anypb.New(&iamv1.RevokeSAKeyResponse{
		KeyId:     string(keyID),
		RevokedAt: TimestampProto(revokedAt),
	})
}
