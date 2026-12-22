// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package publicreadfixture

import (
	"context"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// SuspensionProbe links the AID-36 census to the real listener in
// TestAccountSuspensionStartup. Its commands require a trusted session.
type SuspensionProbe struct {
	Method string
	Call   func(context.Context, iamv1.AccountServiceClient, string) error
}

func SuspensionProbes() []SuspensionProbe {
	return []SuspensionProbe{
		{iamv1.AccountService_GetSuspensionStatus_FullMethodName, func(ctx context.Context, client iamv1.AccountServiceClient, id string) error {
			_, err := client.GetSuspensionStatus(ctx, &iamv1.GetAccountSuspensionStatusRequest{AccountId: id})
			return err
		}},
		{iamv1.AccountService_Suspend_FullMethodName, func(ctx context.Context, client iamv1.AccountServiceClient, id string) error {
			_, err := client.Suspend(ctx, &iamv1.SuspendAccountRequest{AccountId: id, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE, IdempotencyKey: "aid36-suspend"})
			return err
		}},
		{iamv1.AccountService_Resume_FullMethodName, func(ctx context.Context, client iamv1.AccountServiceClient, id string) error {
			_, err := client.Resume(ctx, &iamv1.ResumeAccountRequest{AccountId: id, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, ExpectedRevision: 1, IdempotencyKey: "aid36-resume"})
			return err
		}},
	}
}
