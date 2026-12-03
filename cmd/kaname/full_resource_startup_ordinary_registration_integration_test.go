// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFullStartupOrdinaryRegisterResourceRequiresGrant(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		checkOrdinaryRegistrationGrant(t, mode)
	}
}

func TestGen1StartupOrdinaryRegisterResourceRequiresGrant(t *testing.T) {
	for _, mode := range []string{"prepared", "active"} {
		checkOrdinaryRegistrationGrant(t, mode)
	}
}

func checkOrdinaryRegistrationGrant(t *testing.T, mode string) {
	t.Helper()
	t.Run(mode, func(t *testing.T) {
		t.Run("registration_writer_only", func(t *testing.T) {
			runStartupOrdinaryRegistration(t, mode, false)
		})
		t.Run("registration_writer_with_grant", func(t *testing.T) {
			runStartupOrdinaryRegistration(t, mode, true)
		})
	})
}

func runStartupOrdinaryRegistration(t *testing.T, mode string, grant bool) {
	t.Helper()
	full := mode == "static" || mode == "published"
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}

	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	module := authzguard.ServiceAccountIDForService("vpc")
	seedStartupRegistrationAuthorities(t, ctx, owner, scene, module, grant)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	id := ids.NewID("net")
	recipients := seedOrdinaryRegistrationReaders(t, ctx, owner, bundle, scene, id)
	privileged := kanamepg.New(owner, nil)
	switch mode {
	case "published":
		_, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
	case "static":
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
	case "prepared", "active":
		require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
		if mode == "active" {
			require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
		}
	default:
		t.Fatalf("unknown authority mode %q", mode)
	}
	var runtime *pgxpool.Pool
	var profile *fullStartupProfile
	var svcs *services
	var trace *resourceStartupQueryTrace
	if full {
		ctx, runtime, profile, svcs, _, trace = wireStartupRegistration(t, ctx, cfg, owner, logger)
		require.Equal(t, mode == "published", profile.publication != nil)
		require.True(t, svcs.resourceRegistrar.CanRegisterInitialAccessLabels())
	} else {
		ctx, runtime, svcs, trace = wireGen1RegistryPublication(t, ctx, cfg, owner, testModuleRoster(), model, logger)
	}
	client := startupVPCRegistrationClient(t, cfg, svcs, runtime, profile, trace.observeRegistration)
	version := time.Now().UTC().Truncate(time.Microsecond)
	req := &iamv1.RegisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + id,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account,
		ParentChain: scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		Labels: map[string]string{"team": "ordinary"},
	}
	require.Nil(t, req.GetAccessLabels())

	ask := func(subject, relation, objectType, objectID string) relverdict.Verdict {
		t.Helper()
		tx, err := runtime.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		got, _, err := relverdict.Ask(ctx, tx, relverdict.Query{
			PreparedPlans: model.plans, Subject: "service_account:" + subject,
			Relation: relation, ObjectType: objectType, ObjectID: objectID,
		})
		require.NoError(t, err)
		require.NotEqual(t, relverdict.Unknown, got)
		return got
	}
	checkRead := func(subject string) relverdict.Verdict {
		return ask(subject, "v_get", "vpc_network", id)
	}
	require.Equal(t, relverdict.Allow, ask(module, authzguard.RelationWriteRelation, "account", scene.Account))
	for _, recipient := range recipients {
		require.Equal(t, relverdict.Deny, checkRead(recipient))
	}
	before := ordinaryRegistrationSnapshot(t, ctx, owner, id)
	if grant && full {
		// Omitting the version cannot route a first write through the normal
		// FULL path, even with an enrolled actor that could prove Grant.
		versionless := proto.CloneOf(req)
		versionless.SourceVersion = nil
		reply, err := client.RegisterResource(ctx, versionless)
		require.Nil(t, reply)
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.JSONEq(t, before, ordinaryRegistrationSnapshot(t, ctx, owner, id))
	}
	reply, err := client.RegisterResource(ctx, req)
	if !grant {
		require.Nil(t, reply)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.JSONEq(t, before, ordinaryRegistrationSnapshot(t, ctx, owner, id))
		for _, recipient := range recipients {
			require.Equal(t, relverdict.Deny, checkRead(recipient))
		}
		return
	}
	if err != nil {
		trace.report(t)
	}
	require.NoError(t, err)
	require.NotNil(t, reply)
	var protected, canonical bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT access_labels='{}'::jsonb,
 parent_project_id=$2 AND parent_account_id=$3 AND source_version=$4 AND labels='{"team":"ordinary"}'::jsonb
 FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`,
		id, scene.Project, scene.Account, version).Scan(&protected, &canonical))
	require.True(t, protected)
	require.True(t, canonical)
	for _, recipient := range recipients {
		require.Eventually(t, func() bool {
			return checkRead(recipient) == relverdict.Allow
		}, 20*time.Second, 30*time.Millisecond, "enrolled registration must activate typed access for %s", recipient)
	}
	committed := ordinaryRegistrationSnapshot(t, ctx, owner, id)
	require.NotEqual(t, before, committed)
	for _, replayVersion := range []time.Time{version, version.Add(-time.Second)} {
		replay := proto.CloneOf(req)
		replay.SourceVersion = timestamppb.New(replayVersion)
		reply, err := client.RegisterResource(ctx, replay)
		require.NoError(t, err)
		require.NotNil(t, reply)
		require.JSONEq(t, committed, ordinaryRegistrationSnapshot(t, ctx, owner, id))
	}
	refresh := proto.CloneOf(req)
	refresh.SourceVersion = timestamppb.New(version.Add(time.Second))
	reply, err = client.RegisterResource(ctx, refresh)
	require.NoError(t, err)
	require.NotNil(t, reply)
	var refreshedAt time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT source_version FROM kaname.resource_mirror
 WHERE object_type='vpc.network' AND object_id=$1`, id).Scan(&refreshedAt))
	require.True(t, refreshedAt.Equal(refresh.SourceVersion.AsTime()))
}

// The pre-cutover fixture defines two dormant carriers. One names the exact
// future network. The other selects ordinary metadata within its parent project.
func seedOrdinaryRegistrationReaders(t *testing.T, ctx context.Context, owner *pgxpool.Pool,
	bundle *granteffect.Bundle, scene registrationscene.Scene, id string,
) []string {
	t.Helper()
	writer, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	readers := []struct {
		name               string
		serviceAccountName domain.SvcAccountName
		rule               domain.Rule
		target             domain.AccessTarget
	}{
		{
			name: "ordinary_registration_named_read", serviceAccountName: "startup-registration-named",
			rule:   domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, ResourceNames: []string{id}},
			target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "vpc.network", ID: id}}},
		},
		{
			name: "ordinary_registration_inherited_read", serviceAccountName: "startup-registration-inherited",
			rule:   domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "ordinary"}},
			target: domain.AccessTarget{AllInScope: true},
		},
	}
	recipients := make([]string, 0, len(readers))
	for _, reader := range readers {
		recipient := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(ids.NewID(domain.PrefixServiceAccount))}
		_, err := writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
			ID: domain.ServiceAccountID(recipient.ID), AccountID: domain.AccountID(scene.Account), Name: reader.serviceAccountName,
		})
		require.NoError(t, err)
		role := domain.Role{
			ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ProjectID: domain.ProjectID(scene.Project),
			Name: domain.RoleName(reader.name), Rules: domain.Rules{reader.rule},
		}
		role.Permissions, err = domain.CompileRules(role.Rules)
		require.NoError(t, err)
		projection, err := bundle.Projection(role)
		require.NoError(t, err)
		_, err = writer.RolesW().Insert(ctx, role)
		require.NoError(t, err)
		require.NoError(t, writer.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
		require.NoError(t, writer.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
		require.NoError(t, writer.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(role.Rules)))
		_, err = bindingset.Insert(ctx, writer.AccessBindingsW(), domain.AccessBinding{
			ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
			Scope: domain.ScopeProject, ResourceType: "project", ResourceID: scene.Project, Target: reader.target,
			Status: domain.AccessBindingStatusActive, Subjects: []domain.Subject{recipient}, SubjectType: recipient.Type, SubjectID: recipient.ID,
		})
		require.NoError(t, err)
		recipients = append(recipients, string(recipient.ID))
	}
	require.NoError(t, writer.Commit(ctx))
	return recipients
}

func ordinaryRegistrationSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string) string {
	t.Helper()
	var snapshot string
	require.NoError(t, pool.QueryRow(ctx, `SELECT jsonb_build_object(
 'mirror',(SELECT to_jsonb(m) FROM kaname.resource_mirror m WHERE (object_type,object_id)=('vpc.network',$1)),
 'project_binding',(SELECT count(*) FROM kaname.object_project_binding WHERE (object_type,object_id)=('vpc_network',$1)),
 'scopes',(SELECT count(*) FROM kaname.resource_registration_scope WHERE (object_type,object_id)=('vpc_network',$1)),
 'edges',(SELECT count(*) FROM kaname.resource_parent_edge WHERE (object_type,object_id)=('vpc_network',$1)),
 'receipts',(SELECT count(*) FROM kaname.producer_source_receipt WHERE (object_type,object_id)=('vpc_network',$1)),
 'pointers',(SELECT count(*) FROM kaname.resource_registration_pointer WHERE (object_type,object_id)=('vpc_network',$1)),
 'facts',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.relation,f.subject) FROM kaname.relation_fact f WHERE (object_type,object_id)=('vpc_network',$1)),
 'journal',(SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='vpc_network:'||$1),
 'reconcile',(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE (object_type,object_id)=('vpc.network',$1)),
 'audit',(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.resource_registration.registered'
  AND event_payload#>>'{object,id}'=$1 AND event_payload->>'outcome'='registered')
 )::text`, id).Scan(&snapshot))
	return snapshot
}
