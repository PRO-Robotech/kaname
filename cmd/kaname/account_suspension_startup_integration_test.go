// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAccountSuspensionStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"staged", "full"} {
		t.Run(mode, func(t *testing.T) {
			ctx, db, _, _ := bootRolesOnLiveBase(t)
			owner, id := fullStartupSeedPerson(t, ctx, db, "suspension")
			runtime := fullStartupRuntimePool(t, ctx, db)
			_, bundle := fullStartupTestBundle(t, ctx, db)
			privileged := kanamepg.New(db, nil)
			repo := kanamepg.New(runtime, nil)
			var profile *fullStartupProfile
			if mode == "full" {
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
				contract, e := kanamepg.NewFullWriterContract(ctx, repo, bundle)
				require.NoError(t, e)
				repo, e = repo.WithFullWriterContract(contract)
				require.NoError(t, e)
				ctx = contract.Context(ctx)
				profile = &fullStartupProfile{bundle: bundle, primary: repo, contract: contract}
			} else {
				require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
			}
			ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
			require.NoError(t, err)
			svcs := &services{accountHandler: account.NewHandler(nil, nil, nil, nil, nil)}
			require.Error(t, svcs.wireAccountSuspension(ctx, repo, ops, nil, nil))
			require.NoError(t, svcs.wireAccountSuspension(ctx, repo, ops, profile, bundle))
			req := &iamv1.GetAccountSuspensionStatusRequest{AccountId: id}
			_, err = svcs.accountHandler.GetSuspensionStatus(ctx, req)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			// Go through the trusted forwarder extraction. A caller-supplied user
			// field or a standing credential cannot substitute for this session.
			now := time.Now().UTC().Add(-time.Minute)
			session := domain.HumanSession{ID: "hss-00000000000000084", UserID: domain.UserID(owner),
				AuthenticatedAt: now, LastPresentedAt: now, ExpiresAt: now.Add(time.Hour), AssuranceLevel: "1",
				PresentedMethods: []string{"password"}, OperationScope: domain.OperationScope{Global: true}}
			bearer, e := domain.NewSessionBearer()
			require.NoError(t, e)
			writer, e := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
			require.NoError(t, e)
			defer func() { _ = writer.Rollback(ctx) }()
			require.NoError(t, writer.InsertSession(ctx, session, bearer.Digest()))
			require.NoError(t, writer.RememberFirstAuthentication(ctx, session.UserID, now))
			require.NoError(t, writer.Commit(ctx))
			ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, owner, edgecredential.MetaSessionID, string(session.ID), principalwire.MetaTokenACR, "1"))
			info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccountService_GetSuspensionStatus_FullMethodName}
			handler := grpc.UnaryHandler(func(c context.Context, q any) (any, error) {
				return svcs.accountHandler.GetSuspensionStatus(edgecredential.From(c), q.(*iamv1.GetAccountSuspensionStatusRequest))
			})
			chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
			for i := len(chain) - 1; i >= 0; i-- {
				ic, next := chain[i], handler
				handler = func(c context.Context, q any) (any, error) { return ic(c, q, info, next) }
			}
			out, e := handler(ctx, req)
			require.NoError(t, e)
			state := out.(*iamv1.AccountSuspensionStatus)
			require.Equal(t, id, state.GetAccountId())
			require.False(t, state.GetSuspended())
			require.Zero(t, state.GetRevision())
			require.Nil(t, state.GetChangedAt())
		})
	}
}

func TestAccountSuspensionPublishedPolicyRequiresPin(t *testing.T) {
	_, writers, err := (&publishedWriterGenerations{}).accountAccessPolicy(context.Background())
	require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
	require.Nil(t, writers)
}
