// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	resourcemetadataapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/resource_metadata"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	gateway "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestAccountSuspensionStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"staged", "full", "published"} {
		t.Run(mode, func(t *testing.T) {
			base, db, _, logger := bootRolesOnLiveBase(t)
			ctx := base
			target, missing := ids.NewID(domain.PrefixAccount), ids.NewID(domain.PrefixAccount)
			if mode == "full" {
				target, missing = "aid36-foreign", "aid36-absent"
			}
			owner, id := fullStartupSeedPersonIn(t, ctx, db, "suspension", target)
			stranger, _ := fullStartupSeedPerson(t, ctx, db, "suspension stranger")
			actor, neighbor := fullStartupSeedPerson(t, ctx, db, "suspension operator")
			fixture, e := db.Begin(ctx)
			require.NoError(t, e)
			defer func() { _ = fixture.Rollback(ctx) }()
			_, created, e := kanamepg.NewClusterAdminGrantWriter(db).Grant(ctx, fixture, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
			require.NoError(t, e)
			require.True(t, created)
			require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, fixture, []service.RelationTuple{
				{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + id},
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + neighbor},
				{User: "user:" + owner, Relation: "viewer", Object: "account:" + id},
				{User: "user:" + actor, Relation: "viewer", Object: "account:" + neighbor},
			}))
			_, e = fixture.Exec(ctx, `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state) VALUES($1,'totp','material','active')`, actor)
			require.NoError(t, e)
			var project string
			if mode == "published" {
				seedSuspensionRegistries(t, ctx, fixture, id, neighbor)
				require.NoError(t, fixture.QueryRow(ctx, "SELECT id FROM kaname.projects WHERE account_id=$1 AND name='registry-a'", id).Scan(&project))
				_, e = fixture.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('account',$1,'v_get',$4),('account',$2,'v_get',$4),('project',$3,'v_get',$4)`, id, neighbor, project, "user:"+owner)
				require.NoError(t, e)
			}
			require.NoError(t, fixture.Commit(ctx))
			model, bundle := fullStartupTestBundle(t, ctx, db)
			privileged := kanamepg.New(db, nil)
			if mode == "published" {
				halves, err := kanamepg.NewCatalogRepo(db).ReadCatalogHalves(ctx)
				require.NoError(t, err)
				facts, err := catalog.NewFacts(halves)
				require.NoError(t, err)
				grantAnonymousRegistryRead(t, ctx, privileged, facts, id, neighbor)
				t.Setenv(catalogSnapshotRefreshKnob, "30000")
				_, e = privileged.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, e)
			}
			runtime := fullStartupRuntimePool(t, ctx, db)
			repo := kanamepg.New(runtime, nil)
			var profile *fullStartupProfile
			var pin grpc.UnaryServerInterceptor
			switch mode {
			case "published":
				cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}}
				ctx, profile, e = prepareFullStartup(ctx, cfg, runtime, slog.Default())
				require.NoError(t, e)
				require.NotNil(t, profile.publication)
				repo, model = profile.primary, profile.model
				pin, e = authorizeapp.PublicationUnary(profile.publication.store)
				require.NoError(t, e)
			case "full":
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
				contract, e := kanamepg.NewFullWriterContract(ctx, repo, bundle)
				require.NoError(t, e)
				repo, e = repo.WithFullWriterContract(contract)
				require.NoError(t, e)
				ctx = contract.Context(ctx)
				profile = &fullStartupProfile{bundle: bundle, primary: repo, contract: contract}
			case "staged":
				require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
			}
			ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
			require.NoError(t, err)
			decisions := kanamepg.NewPrimaryAccountDecisions(runtime, model.plans)
			gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, model.plans), personmarks.New(runtime))
			getAccount := account.NewGetAccountUseCase(decisions.PublicViews(repo)).WithRelationStore(gates)
			svcs := &services{accountHandler: account.NewHandler(nil, nil, nil, getAccount, nil), ownGates: gates}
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
			other := session
			other.ID, other.UserID = "hss-00000000000000086", domain.UserID(stranger)
			otherBearer, err := domain.NewSessionBearer()
			require.NoError(t, err)
			require.NoError(t, writer.InsertSession(ctx, other, otherBearer.Digest()))
			require.NoError(t, writer.RememberFirstAuthentication(ctx, other.UserID, now))
			require.NoError(t, writer.Commit(ctx))
			expand := accessbindingapp.NewExpandAccessUseCase(decisions, logger)
			svcs.accessBindingHandler = accessbindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithExpandAccess(expand)
			svcs.resourceMetadata = resourcemetadataapp.NewHandler(kanamepg.NewResourceMetadataRepo(runtime, model.plans))
			conn := accountSuspensionConn(t, ctx, runtime, svcs, ops, decisions, pin)
			client := iamv1.NewAccountServiceClient(conn)
			bindings := iamv1.NewAccessBindingServiceClient(conn)
			mirrors := iamv1.NewResourceMetadataServiceClient(conn)
			call := func(person string, sid domain.HumanSessionID, acr string) context.Context {
				return metadata.NewOutgoingContext(ctx, metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, person, edgecredential.MetaSessionID, string(sid), principalwire.MetaTokenACR, acr))
			}
			// AID-36. Use the same caller and a valid request for both IDs.
			// Compare the entire returned status, including error details.
			foreign := call(stranger, other.ID, "2")
			for _, probe := range publicreadfixture.SuspensionProbes() {
				existing := probe.Call(foreign, client, id)
				absent := probe.Call(foreign, client, missing)
				require.Equal(t, codes.PermissionDenied, status.Code(existing), "%s: %v", probe.Method, existing)
				require.Equal(t, codes.PermissionDenied, status.Code(absent), "%s: %v", probe.Method, absent)
				// Decode Any before comparing. The wire order of ErrorInfo's
				// metadata map can differ between otherwise equal replies.
				left, err := protojson.Marshal(status.Convert(existing).Proto())
				require.NoError(t, err)
				right, err := protojson.Marshal(status.Convert(absent).Proto())
				require.NoError(t, err)
				require.JSONEq(t, string(left), string(right), probe.Method)
			}
			ownerCtx := call(owner, session.ID, "1")
			state, e := client.GetSuspensionStatus(ownerCtx, req)
			require.NoError(t, e)
			require.Equal(t, id, state.GetAccountId())
			require.False(t, state.GetSuspended())
			require.Zero(t, state.GetRevision())
			require.Nil(t, state.GetChangedAt())

			// A trusted forwarder's assurance value alone cannot replace a
			// successful TOTP verification recorded in this very session.
			command := &iamv1.SuspendAccountRequest{AccountId: id, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE, IdempotencyKey: "suspend-startup"}
			operator := session
			operator.ID, operator.UserID = "hss-00000000000000085", domain.UserID(actor)
			operator.AuthenticatedAt = now.Add(-10 * time.Minute)
			raw, e := domain.NewSessionBearer()
			require.NoError(t, e)
			operatorWriter, e := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
			require.NoError(t, e)
			defer func() { _ = operatorWriter.Rollback(ctx) }()
			require.NoError(t, operatorWriter.InsertSession(ctx, operator, raw.Digest()))
			require.NoError(t, operatorWriter.RememberFirstAuthentication(ctx, operator.UserID, operator.AuthenticatedAt))
			require.NoError(t, operatorWriter.Commit(ctx))
			high := call(actor, operator.ID, "2")
			var challenge metadata.MD
			_, e = client.Suspend(call(actor, operator.ID, "1"), command, grpc.Trailer(&challenge))
			require.Equal(t, codes.Unauthenticated, status.Code(e), "%v", e)
			require.NotEmpty(t, challenge.Get(iamerr.StepUpChallengeTrailer))
			_, e = client.Suspend(high, command)
			require.Equal(t, codes.PermissionDenied, status.Code(e), "%v", e)
			confirmOperatorFactor := func() {
				t.Helper()
				step, err := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
				require.NoError(t, err)
				defer func() { _ = step.Rollback(ctx) }()
				fresh, err := domain.NewSessionBearer()
				require.NoError(t, err)
				_, err = step.PresentInSession(ctx, operator.ID, []string{"totp"}, "2", fresh.Digest(), humansession.PresentationTime{At: time.Now().UTC(), TOTP: humansession.ConfirmTOTPStepUp})
				require.NoError(t, err)
				require.NoError(t, step.Commit(ctx))
			}
			confirmOperatorFactor()
			get := func(target string, visible bool) {
				t.Helper()
				person, mirror := owner, "reg_a"
				if target == neighbor {
					person, mirror = actor, "reg_b"
				}
				if mode == "published" {
					row, err := mirrors.Get(high, &iamv1.GetResourceMetadataRequest{ResourceType: "registry.registries", ResourceId: mirror})
					if visible {
						require.NoError(t, err)
						require.Equal(t, mirror, row.GetResourceId())
					} else {
						require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
						require.Nil(t, row)
					}
				}
				readers := []context.Context{high}
				if target == id {
					readers = append(readers, ownerCtx)
				}
				for _, reader := range readers {
					principals, err := bindings.ExpandAccess(reader, &iamv1.ExpandAccessRequest{ObjectType: "account", ObjectId: target, Relation: "viewer"})
					if visible {
						require.NoError(t, err)
						var listed []string
						for _, principal := range principals.GetPrincipals() {
							listed = append(listed, principal.GetId())
						}
						require.Contains(t, listed, person)
					} else {
						require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
						require.Equal(t, "permission denied", status.Convert(err).Message())
						require.Nil(t, principals)
					}
				}
				out, e := client.Get(high, &iamv1.GetAccountRequest{AccountId: target})
				if !visible {
					require.Equal(t, codes.NotFound, status.Code(e), "%v", e)
					require.Nil(t, out)
					return
				}
				require.NoError(t, e)
				require.Equal(t, target, out.GetId())
			}
			var registry func(bool)
			var streams func(codes.Code)
			if mode == "published" {
				registry = suspensionRegistryChecks(t, repo, profile.publication.store)
				streams = suspensionSubscriptions(t, runtime, &services{
					subscriptionDoor: gates, accountDecisions: decisions, subscriptionPublication: profile.publication.store,
				}, owner, id, neighbor, project)
				registry(true)
			}
			get(id, true)
			get(neighbor, true)
			stop, e := client.Suspend(high, command)
			require.NoError(t, e)
			require.NotEmpty(t, stop.GetId())
			require.True(t, stop.GetDone())
			require.Nil(t, stop.GetError())
			require.Nil(t, stop.GetMetadata())
			get(id, false)
			get(neighbor, true)
			if registry != nil {
				streams(codes.NotFound)
				registry(false)
			}
			for _, reader := range []context.Context{ownerCtx, high} {
				view, e := client.GetSuspensionStatus(reader, req)
				require.NoError(t, e)
				require.True(t, view.GetSuspended())
				require.EqualValues(t, 1, view.GetRevision())
			}
			retry, e := client.Suspend(high, command)
			require.NoError(t, e)
			require.Equal(t, stop.GetId(), retry.GetId())
			rest := suspensionREST(t, high, client, id)
			again := rest(":suspend", `{"reason":"REASON_ABUSE","idempotencyKey":"suspend-startup"}`, http.StatusOK)
			require.Equal(t, stop.GetId(), again["id"])
			require.Nil(t, again["metadata"])
			require.Equal(t, float64(codes.NotFound), rest("", "", http.StatusNotFound)["code"])
			current := rest("/suspensionStatus", "", http.StatusOK)
			require.Equal(t, id, current["accountId"])
			require.Equal(t, true, current["suspended"])
			require.Equal(t, "1", current["revision"])
			require.NotContains(t, current, "ownerUserId")
			if mode == "published" {
				// A second replica publishes while the original listener still
				// holds the previous model. The first must confirm a new pin
				// before serving B again. Refresh must never reopen A.
				before, e := profile.publication.store.Pin(ctx)
				require.NoError(t, e)
				publisher := startPublicationReplica(t, base, db, logger, actor, owner)
				result := publishReplicaDocument(t, publicationReplicaContext(base, actor), publisher, replicaPublicationDocument)
				require.Equal(t, profile.publication.snapshot.Revision+1, result.GetModelRevision())
				activateReplicaPublication(t, base, privileged, result.GetModelRevision())
				_, e = client.Get(high, &iamv1.GetAccountRequest{AccountId: neighbor})
				require.Equal(t, codes.Unavailable, status.Code(e), "%v", e)
				principals, err := bindings.ExpandAccess(high, &iamv1.ExpandAccessRequest{ObjectType: "account", ObjectId: neighbor, Relation: "viewer"})
				require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
				require.Nil(t, principals)
				streams(codes.Unavailable)
				require.NoError(t, profile.publication.store.Refresh(base))
				streams(codes.NotFound)
				registry(false)
				_, _, e = profile.publication.writers.accountAccessPolicy(before)
				require.ErrorIs(t, e, authzsnapshot.ErrUnconfirmed)
				get(id, false)
				get(neighbor, true)
				require.Equal(t, "1", rest("/suspensionStatus", "", http.StatusOK)["revision"])
			}
			resumeCommand := &iamv1.ResumeAccountRequest{AccountId: id, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, ExpectedRevision: 1, IdempotencyKey: "resume-startup"}
			for _, expired := range []bool{false, true} {
				tag, e := db.Exec(ctx, `UPDATE kaname.human_sessions
 SET second_factor_verified_at = CASE WHEN $2 THEN clock_timestamp() - interval '301 seconds' END
 WHERE id = $1`, string(operator.ID), expired)
				require.NoError(t, e)
				require.EqualValues(t, 1, tag.RowsAffected())
				denied, e := client.Resume(high, resumeCommand)
				require.Equal(t, codes.PermissionDenied, status.Code(e), "expired proof %t: %v", expired, e)
				require.Nil(t, denied)
			}
			state, e = client.GetSuspensionStatus(ownerCtx, req)
			require.NoError(t, e)
			require.True(t, state.GetSuspended())
			require.EqualValues(t, 1, state.GetRevision())
			var commands, resumeOperations int
			require.NoError(t, db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.authority_account_access_commands WHERE account_id = $1),
 (SELECT count(*) FROM kaname.operations WHERE account_id = $1 AND metadata_type = $2)`,
				id, "type.googleapis.com/kaname.cloud.iam.v1.ResumeAccountMetadata").Scan(&commands, &resumeOperations))
			require.Equal(t, 1, commands)
			require.Zero(t, resumeOperations)
			confirmOperatorFactor()
			restore, e := client.Resume(high, resumeCommand)
			require.NoError(t, e)
			require.True(t, restore.GetDone())
			require.Nil(t, restore.GetError())
			require.NotEqual(t, stop.GetId(), restore.GetId())
			resumed := rest(":resume", `{"reason":"REASON_ABUSE_RESOLVED","idempotencyKey":"resume-startup","expectedRevision":"1"}`, http.StatusOK)
			require.Equal(t, restore.GetId(), resumed["id"])
			require.Equal(t, "2", rest("/suspensionStatus", "", http.StatusOK)["revision"])
			require.Equal(t, id, rest("", "", http.StatusOK)["id"])
			get(id, true)
			get(neighbor, true)
			if registry != nil {
				streams(codes.OK)
				registry(true)
			}
		})
	}
}

// The anonymous grant is direct on a registry and inherited on its
// repository. Both decisions must follow the registry's actual account.
func seedSuspensionRegistries(t *testing.T, ctx context.Context, tx pgx.Tx, a, b string) {
	t.Helper()
	for i, account := range []string{a, b} {
		suffix := []string{"a", "b"}[i]
		project := ids.NewID("prj")
		_, err := tx.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,$3)`, project, account, "registry-"+suffix)
		require.NoError(t, err)
		registry, child := "reg_"+suffix, "repo_"+suffix
		target := "registry_registry:" + registry
		for _, item := range []resource_mirror.Row{
			{ObjectType: "registry.registries", ObjectID: registry, ParentChain: []string{"project:" + project, "account:" + account}},
			{ObjectType: "registry.repositories", ObjectID: child, ParentChain: []string{target, "project:" + project, "account:" + account}},
		} {
			item.ParentProjectID, item.ParentAccountID = project, account
			item.SourceVersion = time.Now().UTC()
			out, e := resource_mirror.UpsertTx(ctx, tx, item)
			require.NoError(t, e)
			require.True(t, out.Applied)
		}
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
			{User: domain.SpeakerAnonymous, Relation: "public_reader", Object: target},
			{User: target, Relation: "parent", Object: "registry_repository:" + child},
		}))
	}
}

// Native registry actions use the grant and both ordinary role projections.
func grantAnonymousRegistryRead(t *testing.T, ctx context.Context, repo *kanamepg.Repository, facts *catalog.Facts, accounts ...string) {
	t.Helper()
	rules := domain.Rules{{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"}}}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	require.NotEmpty(t, projection.Verbs)
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	for _, account := range accounts {
		role, e := w.RolesW().Insert(ctx, domain.Role{
			ID: domain.RoleID(ids.NewID(domain.PrefixRole)), AccountID: domain.AccountID(account),
			Name: "public_registry_reader", Rules: rules, Permissions: projection.Permissions,
		})
		require.NoError(t, e)
		require.NoError(t, w.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
		require.NoError(t, w.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
		_, e = bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
			ID: domain.AccessBindingID(ids.NewID("acb")), SubjectType: domain.SubjectTypeSystemClass,
			SubjectID: domain.SubjectID(domain.ClassAnonymous), RoleID: role.ID, ResourceType: "account", ResourceID: account,
			Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
		})
		require.NoError(t, e)
	}
	require.NoError(t, w.Commit(ctx))
}

func suspensionRegistryChecks(t *testing.T, repo *kanamepg.Repository, store *authzsnapshot.Store) func(bool) {
	t.Helper()
	ca := moduleroster.NewCA(t, "registry")
	const prefix = moduleidentity.AccountPrefix + "zot-"
	roster, err := moduleidentity.ParseWithIssuers([]string{
		"registry-data/" + prefix + "a=registry-check:reg_a@own",
		"registry-data/" + prefix + "b=registry-check:reg_b@own",
	}, moduleidentity.IssuerSet{"own": {ca.Cert()}})
	require.NoError(t, err)
	handler := internaliam.NewHandler(nil, nil).WithModuleRoster(roster).WithRegistryCheck(registryCheck(repo, nil))
	check := func(suffix string) func(bool) {
		peer := ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/registry-data/sa/"+prefix+suffix)
		return func(allowed bool) {
			t.Helper()
			ctx, err := store.Pin(peer)
			require.NoError(t, err)
			for _, object := range []string{"registry_registry:reg_" + suffix, "registry_repository:repo_" + suffix} {
				resp, e := handler.Check(ctx, &iamv1.CheckRequest{
					SubjectId: domain.SpeakerAnonymous, Relation: "v_get", Object: object, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY,
				})
				if !allowed {
					require.Equal(t, codes.PermissionDenied, status.Code(e), "%s: %v", object, e)
					require.Nil(t, resp)
					continue
				}
				require.NoError(t, e, object)
				require.True(t, resp.GetAllowed(), object)
			}
		}
	}
	a, b := check("a"), check("b")
	return func(visible bool) { t.Helper(); a(visible); b(true) }
}

// Exercise the generated REST bindings with the same trusted test peer.
// Both transports must return the same receipts for the same commands.
func suspensionREST(t *testing.T, operator context.Context, client iamv1.AccountServiceClient, id string) func(string, string, int) map[string]any {
	t.Helper()
	caller, ok := metadata.FromOutgoingContext(operator)
	require.True(t, ok)
	mux := gateway.NewServeMux(gateway.WithMetadata(func(context.Context, *http.Request) metadata.MD { return caller.Copy() }))
	require.NoError(t, iamv1.RegisterAccountServiceHandlerClient(operator, mux, client))
	return func(suffix, body string, want int) map[string]any {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/iam/v1/accounts/"+id+suffix, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		mux.ServeHTTP(reply, req)
		require.Equal(t, want, reply.Code, "%s %s", method, suffix)
		var data map[string]any
		require.NoError(t, json.Unmarshal(reply.Body.Bytes(), &data))
		return data
	}
}

// Use the public listener's real unary chain and a mutually authenticated
// forwarding peer. The embedded catalog, object checks and receipt readers are
// the same ones used by a running server.
func accountSuspensionConn(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, svcs *services, ops *kanamepg.OperationRepo, decisions *kanamepg.PrimaryAccountDecisions, pin grpc.UnaryServerInterceptor) *grpc.ClientConn {
	t.Helper()
	permissions, err := seed.LoadPermissionRegistry(ctx, slog.Default())
	require.NoError(t, err)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented).WithModuleRoster(testModuleRoster())
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: svcs.ownGates, ObjectDecisions: decisions, PositiveTTL: time.Hour})
	require.NoError(t, err)
	latency, err := grpcsrv.NewServerLatency(metrics.NewRegistry().Registerer())
	require.NoError(t, err)
	chain, _, err := publicListenerChain(fwdCfg(acrTestGatewaySAN), slog.Default(), latency, permissions, nil, policy, authzguard.NewAddressGate(personmarks.New(runtime)), door, pin, ops.PublicReads())
	require.NoError(t, err)
	serverTLS, clientTLS := secondLockTLS(t, acrTestGatewaySAN)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.ChainUnaryInterceptor(chain...))
	iamv1.RegisterAccountServiceServer(server, svcs.accountHandler)
	iamv1.RegisterAccessBindingServiceServer(server, svcs.accessBindingHandler)
	iamv1.RegisterResourceMetadataServiceServer(server, svcs.resourceMetadata)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestAccountSuspensionPublishedPolicyRequiresPin(t *testing.T) {
	_, writers, err := (&publishedWriterGenerations{}).accountAccessPolicy(context.Background())
	require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
	require.Nil(t, writers)
}
