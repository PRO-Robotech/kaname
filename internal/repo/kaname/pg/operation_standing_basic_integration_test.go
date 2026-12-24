// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestOperationTarget_StandingBasicProjectRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, tc := range []struct {
		name    string
		machine bool
		update  bool
	}{
		{name: "create_user"},
		{name: "create_service_account", machine: true},
		{name: "update_user", update: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := writerProtocolRigBeforePreparation(t)
			ctx, pool, runtime := r.ctx, r.admin, r.runtime
			seedBasicOwners(t, pool)
			const account = "acc0000000000000bat1"
			const user = "usr0000000000000bat1"
			const machine = "sva0000000000000bat1"
			seedMembership(t, ctx, pool, user, account, "ACTIVE")

			principalType, principalID, prefix := "user", user, domain.PrefixUserOAuthClient
			mint := mintUserCredential
			if tc.machine {
				principalType, principalID, prefix = "service_account", machine, domain.PrefixSAOAuthClient
				mint = mintSACredential
			}
			credentialID, controlID := ids.NewID(prefix), ids.NewID(prefix)
			credential := mint(t, pool, credentialID, principalID)
			control := mint(t, pool, controlID, principalID)
			subject := principalType + ":" + principalID
			_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
				VALUES ('account',$1,'editor',$2) ON CONFLICT DO NOTHING`, account, subject)
			require.NoError(t, err)

			storage := r.repo
			if !tc.machine {
				cfg := runtime.Config()
				cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
				override, err := pgxpool.NewWithConfig(ctx, cfg)
				require.NoError(t, err)
				t.Cleanup(override.Close)
				var isolation string
				require.NoError(t, override.QueryRow(ctx, "SHOW default_transaction_isolation").Scan(&isolation))
				require.Equal(t, "repeatable read", isolation)
				storage = pg.New(override, nil)
			}
			ops, err := pg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
			require.NoError(t, err)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			reader, err := presentedcred.New(presentedcred.Config{
				Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
				Keys: issuanceKeys{}, Revocations: pg.NewMintedTokenRevocationRepo(runtime), RevocationCacheTTL: time.Minute,
				BasicCredentials: newBasicAuthority(t, runtime), Logger: logger,
			})
			require.NoError(t, err)
			plans, err := authzmodel.Shared()
			require.NoError(t, err)
			gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, plans), personmarks.New(runtime))
			door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
				SelfCheck: gates, ObjectDecisions: pg.NewPrimaryAccountDecisions(runtime, plans), Logger: logger,
			})
			require.NoError(t, err)
			present := reader.UnaryOver(nil)
			authorize := door.Unary()

			call := func(secret, id string, repo project.Repo, req proto.Message) (*operationpb.Operation, error) {
				t.Helper()
				incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+secret))
				handler := project.NewHandler(project.NewCreateProjectUseCase(repo, ops),
					project.NewUpdateProjectUseCase(repo, ops).WithRelationStore(gates, logger), nil, nil, nil)
				var method string
				var endpoint grpc.UnaryHandler
				switch request := req.(type) {
				case *iamv1.CreateProjectRequest:
					method = iamv1.ProjectService_Create_FullMethodName
					endpoint = func(c context.Context, _ any) (any, error) { return handler.Create(c, request) }
				case *iamv1.UpdateProjectRequest:
					method = iamv1.ProjectService_Update_FullMethodName
					endpoint = func(c context.Context, _ any) (any, error) { return handler.Update(c, request) }
				default:
					t.Fatalf("unexpected project request %T", req)
				}
				info := &grpc.UnaryServerInfo{FullMethod: method}
				reply, err := present(incoming, req, info, func(c context.Context, req any) (any, error) {
					p := operations.PrincipalFromContext(c)
					proof, ok := presentedcred.VerifiedStanding(c, p)
					require.True(t, ok)
					require.Equal(t, principalType, p.Type)
					require.Equal(t, principalID, p.ID)
					require.Equal(t, presentedcred.Standing{ClientID: id, Basic: true}, proof)
					return authorize(c, req, info, endpoint)
				})
				if err != nil {
					return nil, err
				}
				return reply.(*operationpb.Operation), nil
			}
			success := func(id string) *iamv1.Project {
				t.Helper()
				done := awaitOperation(t, ctx, ops, id)
				require.Nil(t, done.Error)
				require.NotNil(t, done.Response)
				var response iamv1.Project
				require.NoError(t, done.Response.UnmarshalTo(&response))
				require.NotEmpty(t, response.GetId())
				require.Equal(t, account, response.GetAccountId())
				var stored string
				require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM ONLY kaname.projects
					WHERE id=$1 AND account_id=$2 AND name=$3`, response.GetId(), account, response.GetName()).Scan(&stored))
				require.Equal(t, response.GetDescription(), stored)
				return &response
			}

			const initial = "original project description"
			first, err := call(credential, credentialID, storage, &iamv1.CreateProjectRequest{
				AccountId: account, Name: "basic-before-revocation", Description: initial,
			})
			require.NoError(t, err)
			original := success(first.GetId())
			require.Equal(t, initial, original.GetDescription())

			const desired = "description requested by the queued command"
			var request proto.Message = &iamv1.CreateProjectRequest{AccountId: account, Name: "basic-deferred", Description: desired}
			if tc.update {
				_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
					VALUES ('project',$1,'v_update',$2) ON CONFLICT DO NOTHING`, original.GetId(), subject)
				require.NoError(t, err)
				request = &iamv1.UpdateProjectRequest{ProjectId: original.GetId(), Description: desired,
					UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}}}

				// EXCLUSIVE permits plain reads but conflicts with ROW SHARE.
				// The attempted update must roll back while the lock is held.
				hold := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
				start := sync.OnceFunc(func() { close(hold.resume) })
				defer start()
				blocked, err := call(control, controlID, hold, request)
				require.NoError(t, err)
				select {
				case <-hold.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("worker never reached the writer")
				}
				before := standingProjectEffects(t, r, original.GetId())
				lock := mustBeginTx(t, ctx, pool)
				defer func() { _ = lock.Rollback(ctx) }()
				_, err = lock.Exec(ctx, "LOCK TABLE ONLY kaname.user_oauth_clients IN EXCLUSIVE MODE")
				require.NoError(t, err)
				start()
				wait, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				conflict := awaitDelegatedOperation(t, wait, ops, blocked.GetId())
				require.EqualValues(t, codes.Aborted, conflict.Error.GetCode(), "%v", conflict.Error)
				require.Nil(t, conflict.Response)
				require.NoError(t, lock.Rollback(ctx))
				require.Equal(t, before, standingProjectEffects(t, r, original.GetId()))
			}

			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			t.Cleanup(release)
			pending, err := call(credential, credentialID, barrier, request)
			require.NoError(t, err)
			require.NotEmpty(t, pending.GetId())
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the writer")
			}
			var target string
			var standing, session bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT a.target_id, a.execution_standing IS NOT NULL,
				a.execution_login IS NOT NULL FROM ONLY kaname.operation_admissions a
				JOIN ONLY kaname.operations o ON o.id=a.operation_id AND NOT o.done
				WHERE a.operation_id=$1 AND a.account_id=$2 AND a.principal_type=$3 AND a.principal_id=$4
				AND a.target_type='iam.project'`, pending.GetId(), account, principalType, principalID).
				Scan(&target, &standing, &session))
			require.NotEmpty(t, target)
			require.True(t, standing)
			require.False(t, session)

			tx := mustBeginTx(t, ctx, runtime)
			var revoked bool
			if tc.machine {
				_, _, revoked, err = pg.NewSAOAuthClientRepo(runtime).DeleteOwnedByID(ctx, tx, machine, domain.SAOAuthClientID(credentialID))
			} else {
				_, _, revoked, err = pg.NewUserOAuthClientRepo(runtime).DeleteOwnedByID(ctx, tx, user, domain.UserOAuthClientID(credentialID))
			}
			require.NoError(t, err)
			require.True(t, revoked)
			require.NoError(t, tx.Commit(ctx))

			before := standingProjectEffects(t, r, target)
			release()
			denied := awaitOperation(t, ctx, ops, pending.GetId())
			require.NotNil(t, denied.Error)
			require.Equal(t, codes.PermissionDenied, status.FromProto(denied.Error).Code())
			require.Nil(t, denied.Response)
			require.Equal(t, before, standingProjectEffects(t, r, target), "the deferred denial must preserve the project and its effects")

			_, err = call(credential, credentialID, storage, request)
			require.Equal(t, codes.Unauthenticated, status.Code(err))
			allowed, err := call(control, controlID, storage, request)
			require.NoError(t, err)
			changed := success(allowed.GetId())
			require.Equal(t, desired, changed.GetDescription())
			if tc.update {
				require.Equal(t, target, changed.GetId())
			} else {
				require.NotEqual(t, target, changed.GetId())
				require.Equal(t, "basic-deferred", changed.GetName())
			}
		})
	}
}

func standingProjectEffects(t *testing.T, r protocolRig, projectID string) string {
	t.Helper()
	var state string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
		(SELECT to_jsonb(p) FROM ONLY kaname.projects p WHERE p.id=$1),
		(SELECT generation FROM ONLY kaname.operation_live_instances WHERE object_type='iam.project' AND object_id=$1),
		(SELECT count(*) FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=$1),
		(SELECT count(*) FROM kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
		(SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='project:'||$1),
		(SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='project' AND resource_id=$1),
		(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.project' AND object_id=$1)
	)::text`, projectID).Scan(&state))
	return state
}
