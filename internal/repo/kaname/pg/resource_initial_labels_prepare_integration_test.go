// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestResourceFirstRegistrationProtectedPrepareOnly(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	scene := registrationscene.Seed(t, r.ctx, r.admin)
	roster, err := moduleidentity.Parse([]string{"modules/kacho-vpc=module-writer"})
	require.NoError(t, err)
	writer, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(writer)
	_, err = writer.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("vpc")),
		AccountID: domain.AccountID(r.a), Name: "kacho-vpc",
	})
	require.NoError(t, err)
	clusterRecipient, err := writer.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(scene.Account), Name: "registration-grant-reader",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(r.ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{
			{AssignmentID: "protected-prepare", AccountID: scene.Account, Module: "vpc"},
		}}))
	team, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "team", Values: []string{"protected"},
	})
	require.NoError(t, err)
	visibility, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Module: "vpc", Resource: "network", Key: "visibility", Values: []string{"staff"},
	})
	require.NoError(t, err)
	retention, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "retention", Values: []string{"keep"},
	})
	require.NoError(t, err)
	window, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "window", Values: []string{"open"},
	})
	require.NoError(t, err)
	lease, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "lease", Values: []string{"short"},
	})
	require.NoError(t, err)
	subject := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(authzguard.ServiceAccountIDForService("vpc"))}
	project := domain.ScopeAnchor{Type: "project", ID: scene.Project}
	unbounded := seedMetadataActualApplyForSubject(t, r, subject, project, "metadata_actual_apply", nil, team.ID, retention.ID)
	expiry := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond)
	finite := seedMetadataActualApplyForSubject(t, r, subject, project, "metadata_expiring_apply", &expiry, retention.ID, window.ID)
	expired := seedMetadataActualApplyForSubject(t, r, subject, project, "metadata_expired_apply", &expiry, lease.ID)
	// Keep an ACTIVE carrier whose lifetime ended before any test transaction.
	past := expiry.Add(-25 * time.Hour)
	tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings
SET created_at=$2::timestamptz-interval '1 hour',expires_at=$2 WHERE id=$1 AND status='ACTIVE'`, expired, past)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	var ownerUser string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, scene.Account).Scan(&ownerUser))
	recipients := []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerUser)}, subject}
	readRole := domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), Name: "first_registration_reader", ProjectID: domain.ProjectID(scene.Project),
		Rules: domain.Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"},
			MatchAccessLabels: map[string]string{"team": "protected"}}},
	}
	readRole.Permissions, err = domain.CompileRules(readRole.Rules)
	require.NoError(t, err)
	projection, err := r.bundle.Projection(readRole)
	require.NoError(t, err)
	readerSetup, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(readerSetup)
	projectRow := domain.Project{ID: domain.ProjectID(scene.Project), AccountID: domain.AccountID(scene.Account)}
	accountRow := domain.Account{ID: domain.AccountID(scene.Account), OwnerUserID: domain.UserID(ownerUser)}
	var structural []service.RelationTuple
	for _, fact := range append(projectRow.StructuralFacts(), accountRow.StructuralFacts()...) {
		structural = append(structural, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	require.NoError(t, readerSetup.EmitFGARelationWrite(r.ctx, structural))
	_, err = readerSetup.RolesW().Insert(r.ctx, readRole)
	require.NoError(t, err)
	require.NoError(t, readerSetup.RolesW().ReplaceRuleSelectors(r.ctx, readRole.ID, projection.Selectors))
	require.NoError(t, readerSetup.RolesW().ReplaceRoleVerbs(r.ctx, readRole.ID, projection.Verbs))
	require.NoError(t, readerSetup.RolesW().ReplaceRuleRefs(r.ctx, readRole.ID, domain.RuleRefsOf(readRole.Rules)))
	reader, err := bindingset.Insert(r.ctx, readerSetup.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: readRole.ID,
		ResourceType: "project", ResourceID: scene.Project, Scope: domain.ScopeProject, Target: domain.AccessTarget{AllInScope: true},
		SubjectType: recipients[0].Type, SubjectID: recipients[0].ID, Subjects: recipients,
		Status: domain.AccessBindingStatusActive, ExpiresAt: &expiry,
	})
	require.NoError(t, err)
	require.NoError(t, readerSetup.Commit(r.ctx))
	var pointerExists bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS (
		SELECT 1 FROM kaname.relation_fact
		WHERE object_type='project' AND object_id=$1 AND relation='account' AND subject=$2
	)`, scene.Project, "account:"+scene.Account).Scan(&pointerExists))
	require.True(t, pointerExists)
	classification, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "classification", Values: []string{"internal"},
	})
	require.NoError(t, err)
	custody, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "custody", Values: []string{"ops"},
	})
	require.NoError(t, err)
	rules := domain.Rules{accessRoleApply(classification.ID), accessRoleApply(custody.ID)}
	_, authored, err := domain.SplitGrantCapabilityRules(rules)
	require.NoError(t, err)
	require.Len(t, authored, 2)
	require.Equal(t, domain.AccessLabelDefinitionID(classification.ID), authored[0].DefinitionID)
	require.Equal(t, domain.AccessLabelDefinitionID(custody.ID), authored[1].DefinitionID)
	require.NotEqual(t, authored[0].RuleFP, authored[1].RuleFP)
	// У custody сохранена подлинная пара. У classification сохранён отпечаток чужого правила той же роли.
	crossed := authored[0]
	crossed.RuleFP = authored[1].RuleFP
	crossedBinding := seedMetadataActualApplyProjection(t, r, subject, project, "metadata_crossed_apply", nil, rules, []domain.GrantCapabilityRule{crossed, authored[1]})
	// Both physical grants have a folded row. The service account also has a finite deadline.
	clusterSetup, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(clusterSetup)
	clusterWriter := kanamepg.NewClusterAdminGrantWriter(r.admin)
	clusterUser := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerUser)}
	clusterSA := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(clusterRecipient.ID)}
	// A second holder has durable pending authority and no emitted tuple.
	const pendingRelationID = "acb-first-registrati"
	_, err = clusterSetup.Exec(r.ctx, `INSERT INTO kaname.access_bindings
 (id,subject_type,subject_id,granted_relation,is_system,resource_type,resource_id,status)
 VALUES ($1,'service_account',$2,'fga_writer',true,'account',$3,'PENDING')`,
		pendingRelationID, clusterSA.ID, scene.Account)
	require.NoError(t, err)
	_, err = clusterSetup.Exec(r.ctx, `INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id,ordinal)
 VALUES ($1,'service_account',$2,0)`, pendingRelationID, clusterSA.ID)
	require.NoError(t, err)
	clusterSources := make(map[domain.Subject]string)
	for _, recipient := range []domain.Subject{clusterUser, clusterSA} {
		grant, created, err := clusterWriter.Grant(r.ctx, clusterSetup, domain.GrantSubjectType(recipient.Type), recipient.ID, ownerUser)
		require.NoError(t, err)
		require.True(t, created)
		clusterSources[recipient] = string(kaname.CanonicalClusterAdmin) + ":" + string(grant.ID)
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, clusterSetup, []service.RelationTuple{{
			User: domain.FGASubjectRef(string(recipient.Type), string(recipient.ID)), Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
		}}))
	}
	_, err = clusterSetup.Exec(r.ctx, `UPDATE kaname.cluster_admin_grants SET granted_until=$1
 WHERE cluster_id=$2 AND subject_type=$3 AND subject_id=$4`, expiry, domain.ClusterSingletonID, clusterSA.Type, clusterSA.ID)
	require.NoError(t, err)
	require.NoError(t, clusterSetup.Commit(r.ctx))
	// Create an unrelated actual publication before activating the protocol.
	// Its positive receipt applies to the module speaker through the anonymous class.
	const publicationID = "protected-registration-issuer/team/readable"
	publication := publicReadFixtureOver(r.admin)
	registerPublicReadTarget(t, publication, r.admin, publicationID)
	publish(t, publication, publicationID, time.Now().UTC().Truncate(time.Microsecond))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-vpc", true)
	require.NoError(t, gate.AuthorizeAccount(ctx, scene.Account))
	repo := kanamepg.New(r.admin, nil)
	const id = "first-protected-prepare"
	intent := kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionRegister,
		Tuple: outboxtypes.RelationTuple{
			User: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + id,
		},
		Mirror: outboxtypes.ResourceMirrorRow{
			ObjectType: "vpc_network", ObjectID: id, ParentProjectID: scene.Project,
			ParentAccountID: scene.Account, ParentChain: scene.ProjectChain(),
			Labels: map[string]string{"team": "ordinary"}, SourceVersion: time.Now().UTC().Truncate(time.Microsecond),
		},
		InitialAccessLabels: domain.Labels{"team": "protected", "visibility": "staff"},
	}

	t.Run("label source hold requires the private registration frame", func(t *testing.T) {
		for _, statement := range []string{
			`SELECT kaname._authority_resource_first_registration_label_hold_v1(NULL,NULL,NULL,NULL,100,100)`,
			`SELECT kaname._authority_resource_first_registration_topology_hold_v1(NULL,100,100)`,
			`SELECT kaname._authority_resource_first_registration_holder_generations_v1(NULL,100,100)`,
		} {
			var sqlErr *pgconn.PgError
			_, err := r.runtime.Exec(ctx, statement)
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "42501", sqlErr.Code)
			_, err = r.admin.Exec(ctx, statement)
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "42501", sqlErr.Code)
			require.Equal(t, "authority transaction attestation required", sqlErr.Message)
		}
	})
	before := resourcePublicSnapshot(t, r)
	result, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, intent, true)
	var sqlErr *pgconn.PgError
	require.ErrorAs(t, err, &sqlErr)
	require.Equal(t, "55000", sqlErr.Code)
	require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
	require.Equal(t, "actual finalize", trace.Stage)
	require.True(t, trace.RRClosed && trace.TypedRCEntered)
	require.Nil(t, trace.FirstRegistrationIssuerRR)
	require.Equal(t, 16, trace.FirstRegistrationAbsenceReads)
	require.NotNil(t, trace.FirstRegistrationNamedCount)
	require.Equal(t, 2, trace.FirstRegistrationHeldDefinitions)
	require.NotNil(t, trace.FirstRegistrationApplySources)
	require.Equal(t, 1, *trace.FirstRegistrationApplySources)
	require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
	require.Zero(t, result)
	require.Equal(t, before, resourcePublicSnapshot(t, r))

	type heldApplyReceipt struct {
		Authority struct {
			Sources map[string][]struct {
				BindingID domain.AccessBindingID `json:"binding_id"`
			} `json:"sources"`
		} `json:"authority"`
		Alternatives map[string][]struct {
			Index     *int            `json:"candidate_index"`
			ExpiresAt json.RawMessage `json:"expires_at"`
		} `json:"apply_alternatives"`
	}
	t.Run("owner receipt preserves both Apply alternatives and their binding expiry", func(t *testing.T) {
		in := intent.Snapshot()
		in.InitialAccessLabels = domain.Labels{"retention": "keep", "visibility": "staff"}
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "55000", sqlErr.Code)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		var held heldApplyReceipt
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationLabelReceipt, &held))
		require.Len(t, held.Alternatives, 2)
		require.Contains(t, held.Alternatives, visibility.ID)
		require.NotNil(t, held.Alternatives[visibility.ID])
		require.Empty(t, held.Alternatives[visibility.ID])
		require.Len(t, held.Alternatives[retention.ID], 2)
		require.Len(t, held.Authority.Sources[retention.ID], 2)
		var bindings []domain.AccessBindingID
		for i, alternative := range held.Alternatives[retention.ID] {
			require.NotNil(t, alternative.Index)
			require.Equal(t, i, *alternative.Index)
			id := held.Authority.Sources[retention.ID][i].BindingID
			bindings = append(bindings, id)
			if id == unbounded {
				require.Equal(t, "null", string(alternative.ExpiresAt))
			} else {
				var captured time.Time
				require.NoError(t, json.Unmarshal(alternative.ExpiresAt, &captured))
				require.True(t, expiry.Equal(captured))
			}
		}
		require.ElementsMatch(t, []domain.AccessBindingID{unbounded, finite}, bindings)
		require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	for _, tc := range []struct {
		name string
		omit bool
		code string
	}{
		{"empty cluster frontier omitted", true, "42501"},
		{"stale cluster generation witness", false, "P1034"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationInvalidTopology(ctx, repo, r.bundle, gate, intent, tc.omit)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, tc.code, sqlErr.Code)
			require.Equal(t, "held first registration topology", trace.Stage)
			require.False(t, trace.FirstRegistrationTopologyHeld || trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	for _, tc := range []struct {
		name     string
		omitAxis bool
		code     string
	}{
		{"omitted cluster grant predicate", true, "42501"},
		{"stale account ledger generation", false, "P1034"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationInvalidHolders(ctx, repo, r.bundle, gate, intent, tc.omitAxis)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, tc.code, sqlErr.Code)
			require.Equal(t, "held first registration holder generations", trace.Stage)
			require.True(t, trace.FirstRegistrationTopologyHeld)
			require.Empty(t, trace.FirstRegistrationHolderReceipt)
			require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	for _, tc := range []struct {
		name    string
		local   bool
		message string
	}{
		{"stale issuer population", false, "registration issuer population changed"},
		{"issuer population requires global admission", true, "registration complete mutation classification changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationInvalidIssuer(ctx, repo, r.bundle, gate, intent, tc.local)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "P1034", sqlErr.Code)
			require.Equal(t, tc.message, sqlErr.Message)
			require.Equal(t, "private direct prepare", trace.Stage)
			require.True(t, trace.RRClosed && trace.TypedRCEntered)
			require.NotNil(t, trace.FirstRegistrationIssuerRR)
			require.Empty(t, trace.FirstRegistrationIssuerReceipt)
			require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	for _, tc := range []struct {
		name     string
		producer bool
	}{
		{"prepared issuer rejects changed actor epoch", false},
		{"prepared issuer rejects changed producer generation", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationStaleIssuerWitness(ctx, repo, r.bundle, gate, intent, tc.producer)
			require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
			require.Equal(t, "held first registration issuer witnesses", trace.Stage)
			require.NotEmpty(t, trace.FirstRegistrationIssuerReceipt)
			require.NotNil(t, trace.FirstRegistrationIssuerRR)
			require.Positive(t, trace.FirstRegistrationIssuerRR.ReceiptCount)
			require.False(t, trace.FirstRegistrationIssuerRechecked || trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	t.Run("issuer population helper storage contract detects drift", func(t *testing.T) {
		tx, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		var trusted bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&trusted))
		require.True(t, trusted)
		_, err = tx.Exec(ctx, `ALTER FUNCTION kaname.authority_policy_population_read(integer) VOLATILE`)
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&trusted))
		require.False(t, trusted)
	})
	withApply := intent.Snapshot()
	withApply.InitialAccessLabels = domain.Labels{"team": "protected", "window": "open"}
	t.Run("resource prewait holds protected registration sources in one call", func(t *testing.T) {
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationCombinedHolds(ctx, repo, r.bundle, gate, withApply, "")
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		require.Equal(t, "actual finalize", trace.Stage)
		require.True(t, trace.RRClosed && trace.TypedRCEntered && trace.FirstRegistrationTopologyHeld && trace.FirstRegistrationIssuerRechecked)
		require.Equal(t, 16, trace.FirstRegistrationAbsenceReads)
		require.NotNil(t, trace.FirstRegistrationNamedCount)
		require.Equal(t, 2, trace.FirstRegistrationHeldDefinitions)
		require.NotNil(t, trace.FirstRegistrationApplySources)
		var holders []json.RawMessage
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationHolderReceipt, &holders))
		require.Len(t, holders, 5)
		var relations struct {
			Actor          string            `json:"actor"`
			ProjectID      string            `json:"project_id"`
			AccountID      string            `json:"account_id"`
			Scopes         []json.RawMessage `json:"scopes"`
			RecipientCount int               `json:"recipient_count"`
			Bindings       []struct {
				ID         string `json:"id"`
				Status     string `json:"status"`
				Relation   string `json:"relation"`
				ScopeID    string `json:"scope_id"`
				Recipients []struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				} `json:"recipients"`
			} `json:"bindings"`
		}
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationRelationCustody, &relations))
		require.Equal(t, string(subject.ID), relations.Actor)
		require.Equal(t, scene.Project, relations.ProjectID)
		require.Equal(t, scene.Account, relations.AccountID)
		require.Len(t, relations.Scopes, 4)
		require.Positive(t, relations.RecipientCount)
		foundPending := false
		for _, binding := range relations.Bindings {
			if binding.ID == pendingRelationID {
				require.False(t, foundPending)
				foundPending = true
				require.Equal(t, "PENDING", binding.Status)
				require.Equal(t, authzguard.RelationWriteRelation, binding.Relation)
				require.Equal(t, scene.Account, binding.ScopeID)
				require.Len(t, binding.Recipients, 1)
				require.Equal(t, string(clusterSA.Type), binding.Recipients[0].Type)
				require.Equal(t, string(clusterSA.ID), binding.Recipients[0].ID)
			}
		}
		require.True(t, foundPending)
		var custody struct {
			Roles []struct {
				ID     domain.RoleID `json:"id"`
				Status string        `json:"status"`
			} `json:"roles"`
		}
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationRoleCustody, &custody))
		heldRoles := make(map[domain.RoleID]string, len(custody.Roles))
		for _, role := range custody.Roles {
			require.NotContains(t, heldRoles, role.ID)
			heldRoles[role.ID] = role.Status
		}
		require.Equal(t, "apply_matches", heldRoles[readRole.ID])
		var crossedRole domain.RoleID
		for _, grant := range trace.FirstRegistrationBindingGrants {
			if grant.Binding == string(crossedBinding) {
				crossedRole = grant.Role
			}
		}
		require.NotEmpty(t, crossedRole)
		require.Equal(t, "apply_mismatch", heldRoles[crossedRole])
		require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	t.Run("resource prewait rejects incomplete protected registration source inventory", func(t *testing.T) {
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationCombinedHolds(ctx, repo, r.bundle, gate, intent, "holders")
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "42501", sqlErr.Code)
		require.Equal(t, "protected first registration source inventory differs", sqlErr.Message)
		require.Equal(t, "resource prewait with first registration source holds", trace.Stage)
		require.True(t, trace.RRClosed && trace.TypedRCEntered)
		require.Empty(t, trace.FirstRegistrationIssuerReceipt)
		require.Empty(t, trace.FirstRegistrationLabelReceipt)
		require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	t.Run("resource prewait rejects omitted held roles", func(t *testing.T) {
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationCombinedHolds(ctx, repo, r.bundle, gate, intent, "roles")
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "42501", sqlErr.Code)
		require.Equal(t, "first registration role inventory incomplete", sqlErr.Message)
		require.Equal(t, "resource prewait with first registration source holds", trace.Stage)
		require.True(t, trace.RRClosed && trace.TypedRCEntered)
		require.Empty(t, trace.FirstRegistrationRoleCustody)
		require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	for _, tc := range []struct{ name, message string }{
		{"omit relation subject", "roleless subject predicates incomplete"},
		{"mix relation subject", "roleless subject predicate differs"},
		{"mix relation scope", "roleless scope coordinate differs"},
	} {
		t.Run("resource prewait rejects "+tc.name, func(t *testing.T) {
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationCombinedHolds(ctx, repo, r.bundle, gate, intent, tc.name)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "42501", sqlErr.Code)
			require.Equal(t, tc.message, sqlErr.Message)
			require.Equal(t, "resource prewait with first registration source holds", trace.Stage)
			require.True(t, trace.RRClosed && trace.TypedRCEntered)
			require.Empty(t, trace.FirstRegistrationRelationCustody)
			require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	t.Run("runtime login prepares protected registration without private access", func(t *testing.T) {
		var effective, session string
		var canReadReceipt, canReadEpochs, canReadPrivateEpoch, canReadManifest, canRequireApply bool
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT current_user,session_user,
 has_table_privilege(current_user,'kaname.producer_source_receipt','SELECT'),
 has_function_privilege(current_user,'kaname.authority_policy_epoch_read(text[])','EXECUTE'),
 has_table_privilege(current_user,'kaname.authority_policy_epoch','SELECT'),
 has_function_privilege(current_user,'kaname._authority_resource_manifest_v2()','EXECUTE'),
 has_function_privilege(current_user,'kaname._authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','EXECUTE')`).
			Scan(&effective, &session, &canReadReceipt, &canReadEpochs, &canReadPrivateEpoch, &canReadManifest, &canRequireApply))
		require.Equal(t, r.role, effective)
		require.Equal(t, r.role, session)
		require.True(t, canReadReceipt && canReadEpochs)
		require.False(t, canReadPrivateEpoch || canReadManifest || canRequireApply)

		result, trace, err := kanamepg.ProbeRuntimeFirstRegistrationCombinedHolds(ctx, r.repo, r.bundle, gate, withApply, false)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "55000", sqlErr.Code)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		require.Equal(t, "actual finalize", trace.Stage)
		require.True(t, trace.RRClosed && trace.TypedRCEntered)
		require.Empty(t, trace.FirstRegistrationRoleCustody)
		require.False(t, trace.FirstRegistrationIssuerRechecked || trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	for _, tc := range []struct {
		name    string
		labels  domain.Labels
		expired bool
	}{
		{"runtime final rejects a label without Apply", intent.InitialAccessLabels, false},
		{"runtime final rejects an expired Apply", domain.Labels{"lease": "short"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := intent.Snapshot()
			in.InitialAccessLabels = tc.labels
			if tc.expired {
				_, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
				var sqlErr *pgconn.PgError
				require.ErrorAs(t, err, &sqlErr)
				require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
				var held heldApplyReceipt
				require.NoError(t, json.Unmarshal(trace.FirstRegistrationLabelReceipt, &held))
				require.Len(t, held.Authority.Sources[lease.ID], 1)
				require.Equal(t, expired, held.Authority.Sources[lease.ID][0].BindingID)
				require.Len(t, held.Alternatives[lease.ID], 1)
				alternative := held.Alternatives[lease.ID][0]
				require.NotNil(t, alternative.Index)
				require.Zero(t, *alternative.Index)
				var captured time.Time
				require.NoError(t, json.Unmarshal(alternative.ExpiresAt, &captured))
				require.True(t, past.Equal(captured))
			}
			result, trace, err := kanamepg.ProbeRuntimeFirstRegistrationCombinedHolds(ctx, r.repo, r.bundle, gate, in, false)
			var sqlErr *pgconn.PgError
			require.Error(t, err, "этап подготовки регистрации: %q", trace.Stage)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.False(t, errors.As(err, &sqlErr), "публичный отказ не раскрывает SQL")
			require.Equal(t, "42501", trace.FinalSQLState)
			require.Equal(t, "resource_registration_initial_labels_apply_denied", trace.FinalConstraint)
			require.Equal(t, "actual finalize", trace.Stage)
			require.True(t, trace.RRClosed && trace.TypedRCEntered)
			require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}
	t.Run("runtime prewait rejects omitted held roles", func(t *testing.T) {
		result, trace, err := kanamepg.ProbeRuntimeFirstRegistrationCombinedHolds(ctx, r.repo, r.bundle, gate, intent, true)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "42501", sqlErr.Code)
		require.Equal(t, "first registration role inventory incomplete", sqlErr.Message)
		require.Equal(t, "resource prewait with first registration source holds", trace.Stage)
		require.True(t, trace.RRClosed && trace.TypedRCEntered)
		require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	t.Run("Grant census keeps each typed recipient and its carrier lifetime", func(t *testing.T) {
		other, err := r.admin.Acquire(ctx)
		require.NoError(t, err)
		defer other.Release()
		tryWriterLock := func(statement string) error {
			t.Helper()
			tx, err := other.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, statement)
			return err
		}
		mutationLocks := []string{
			"LOCK TABLE ONLY kaname.resource_parent_edge IN ROW EXCLUSIVE MODE NOWAIT",
			"LOCK TABLE ONLY kaname.relation_fact IN ROW EXCLUSIVE MODE NOWAIT",
			"LOCK TABLE ONLY kaname.clusters IN ROW EXCLUSIVE MODE NOWAIT",
			"LOCK TABLE ONLY kaname.access_binding_emitted_tuples IN ROW EXCLUSIVE MODE NOWAIT",
			"LOCK TABLE ONLY kaname.cluster_admin_grants IN ROW EXCLUSIVE MODE NOWAIT",
		}
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationBindingGrants(ctx, repo, r.bundle, gate, intent, func(pid uint32) {
			require.NotEqual(t, pid, other.Conn().PgConn().PID())
			for _, statement := range mutationLocks {
				var busy *pgconn.PgError
				require.ErrorAs(t, tryWriterLock(statement), &busy)
				require.Equal(t, "55P03", busy.Code)
			}
		})
		for _, statement := range mutationLocks {
			require.NoError(t, tryWriterLock(statement))
		}
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		require.True(t, trace.RRClosed && trace.TypedRCEntered)
		require.True(t, trace.FirstRegistrationTopologyHeld)
		var held []struct {
			Kind   int    `json:"kind"`
			Type   string `json:"type"`
			ID     string `json:"id"`
			Count  *int   `json:"count"`
			Digest string `json:"states_sha256"`
		}
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationHolderReceipt, &held))
		type axis struct {
			kind            int
			typ, id, source string
		}
		const ledger = "FROM ONLY kaname.access_binding_emitted_tuples r WHERE r.object=$1::text||':'||$2::text"
		axes := []axis{
			{35, "project", scene.Project, ledger},
			{35, "account", scene.Account, ledger},
			{35, "cluster", domain.ClusterSingletonID, ledger},
			{6, "cluster", domain.ClusterSingletonID, "FROM ONLY kaname.relation_fact r WHERE r.object_type=$1 AND r.object_id=$2"},
			{36, "cluster", domain.ClusterSingletonID, "FROM ONLY kaname.cluster_admin_grants r WHERE $1::text='cluster' AND r.cluster_id=$2"},
		}
		require.Len(t, held, len(axes))
		for i, axis := range axes {
			require.Equal(t, axis.kind, held[i].Kind)
			require.Equal(t, axis.typ, held[i].Type)
			require.Equal(t, axis.id, held[i].ID)
			require.NotNil(t, held[i].Count)
			var count int
			var digest string
			query := `SELECT count(*), encode(sha256(convert_to(
 coalesce(jsonb_agg(state ORDER BY state COLLATE "C"),'[]'::jsonb)::text,'UTF8')),'hex')
 FROM (SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text AS state ` + axis.source + `) generations`
			require.NoError(t, other.QueryRow(ctx, query, axis.typ, axis.id).Scan(&count, &digest))
			require.Equal(t, count, *held[i].Count)
			require.Equal(t, digest, held[i].Digest)
		}
		require.NotNil(t, trace.FirstRegistrationNamedCount)
		require.Equal(t, recipients[0], trace.FirstRegistrationOwner)
		require.Positive(t, trace.FirstRegistrationOwnerEffects)
		var installationHolders []kanamepg.PrivateRegistrationLedgerHolder
		for _, holder := range trace.FirstRegistrationLedgerHolders {
			if holder.Tuple.Relation == authzguard.RelationWriteRelation && holder.Tuple.Object == "account:"+scene.Account {
				installationHolders = append(installationHolders, holder)
			}
		}
		require.Len(t, installationHolders, 1)
		require.Equal(t, subject, installationHolders[0].Recipient)
		require.NotEmpty(t, installationHolders[0].Binding)
		require.Empty(t, installationHolders[0].Role)
		require.Zero(t, installationHolders[0].Member)
		var relationGrants []kanamepg.PrivateRegistrationScopeRelation
		for _, grant := range trace.FirstRegistrationScopeRelations {
			if grant.Binding == installationHolders[0].Binding {
				relationGrants = append(relationGrants, grant)
			}
		}
		require.Len(t, relationGrants, 1)
		require.Equal(t, subject, relationGrants[0].Recipient)
		require.Equal(t, authzguard.RelationWriteRelation, relationGrants[0].Relation)
		require.True(t, relationGrants[0].Folded)
		require.Nil(t, relationGrants[0].ExpiresAt)
		require.True(t, trace.FirstRegistrationRoleProjections[readRole.ID])
		issuer := trace.FirstRegistrationIssuerRR
		require.NotNil(t, issuer)
		require.Equal(t, subject, issuer.Actor)
		var issuerReceipt struct {
			Population json.RawMessage `json:"population"`
			Actor      string          `json:"actor"`
			Service    string          `json:"service"`
			ObjectType string          `json:"object_type"`
			ObjectID   string          `json:"object_id"`
		}
		require.NoError(t, json.Unmarshal(trace.FirstRegistrationIssuerReceipt, &issuerReceipt))
		require.JSONEq(t, string(issuer.Population), string(issuerReceipt.Population))
		require.Equal(t, string(subject.ID), issuerReceipt.Actor)
		require.Equal(t, "vpc", issuerReceipt.Service)
		require.Equal(t, "vpc.network", issuerReceipt.ObjectType)
		require.Equal(t, id, issuerReceipt.ObjectID)
		require.True(t, trace.FirstRegistrationIssuerNewEpoch)
		var newEpochExists bool
		require.NoError(t, other.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kaname.authority_policy_epoch
 WHERE key='object:'||jsonb_build_array($1::text,$2::text)::text)`, issuerReceipt.ObjectType, id).Scan(&newEpochExists))
		require.False(t, newEpochExists)
		var epochs map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(issuer.Epochs, &epochs))
		for _, guard := range []string{"*", "service_account:" + string(subject.ID), "role:" + string(readRole.ID), "scope:" + r.a, "scope:" + scene.Account} {
			require.Contains(t, epochs, guard)
			require.NotEqual(t, "null", string(epochs[guard]))
		}
		keys := make([]string, 0, len(epochs))
		for k := range epochs {
			keys = append(keys, k)
		}
		var currentEpochs, population json.RawMessage
		require.NoError(t, other.QueryRow(ctx, `SELECT kaname.authority_policy_epoch_read($1::text[])`, keys).Scan(&currentEpochs))
		require.JSONEq(t, string(currentEpochs), string(issuer.Epochs))
		require.NoError(t, other.QueryRow(ctx, `SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
 FROM kaname.authority_policy_population_read(100000)`).Scan(&population))
		require.JSONEq(t, string(population), string(issuer.Population))
		var receiptCount int
		require.NoError(t, other.QueryRow(ctx, `SELECT count(*) FROM kaname.producer_source_receipt
 WHERE active AND ((kind='registration_owner' AND subject_type=$1 AND subject_id=$2) OR (kind='publication' AND $3))`,
			string(subject.Type), string(subject.ID), slices.Contains(domain.SpeakerClasses(domain.FGASubjectRef(string(subject.Type), string(subject.ID))), domain.SpeakerAnonymous)).Scan(&receiptCount))
		require.Positive(t, receiptCount)
		require.Equal(t, receiptCount, issuer.ReceiptCount)
		require.True(t, trace.FirstRegistrationIssuerRechecked)
		speaker := domain.FGASubjectRef(string(subject.Type), string(subject.ID))
		bind, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: project, RoleID: readRole.ID})
		require.NoError(t, err)
		apply, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityApplyAccessLabel, Anchor: project, DefinitionID: domain.AccessLabelDefinitionID(team.ID)})
		require.NoError(t, err)
		for _, ref := range []grantcapability.Reference{bind, apply} {
			require.Contains(t, issuer.Questions, domain.MembershipTuple{User: speaker, Relation: ref.Relation, Object: ref.Object()})
		}
		for _, q := range issuer.Questions {
			require.Equal(t, speaker, q.User)
		}
		require.Contains(t, issuer.Questions, domain.MembershipTuple{User: speaker, Relation: "admin", Object: "project:" + scene.Project})
		require.NotContains(t, issuer.Questions, domain.MembershipTuple{User: speaker, Relation: "admin", Object: "account:" + r.a})
		var got []domain.Subject
		var crossedRole domain.RoleID
		for _, grant := range trace.FirstRegistrationBindingGrants {
			if grant.Binding == string(crossedBinding) {
				crossedRole = grant.Role
			}
			if grant.Binding != string(reader.ID) {
				continue
			}
			got = append(got, grant.Recipient)
			require.Positive(t, grant.AuthoredCount)
			require.Equal(t, grant.AuthoredCount, grant.MaterializedCount)
			require.NotNil(t, grant.ExpiresAt)
			require.True(t, expiry.Equal(*grant.ExpiresAt))
			require.False(t, grant.Pending || grant.ProjectionPending)
		}
		require.Equal(t, recipients, got)
		require.NotEmpty(t, crossedRole)
		require.Contains(t, trace.FirstRegistrationRoleProjections, crossedRole)
		require.False(t, trace.FirstRegistrationRoleProjections[crossedRole])
		var admins []domain.Subject
		for _, grant := range trace.FirstRegistrationClusterAdmins {
			sourceID, seeded := clusterSources[grant.Recipient]
			if !seeded {
				continue
			}
			admins = append(admins, grant.Recipient)
			require.Equal(t, sourceID, grant.SourceID)
			require.True(t, grant.Folded)
			require.Positive(t, grant.Effects)
			if grant.Recipient == clusterSA {
				require.NotNil(t, grant.ExpiresAt)
				require.True(t, expiry.Equal(*grant.ExpiresAt))
			} else {
				require.Nil(t, grant.ExpiresAt)
			}
		}
		require.ElementsMatch(t, []domain.Subject{clusterUser, clusterSA}, admins)

		require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})

	t.Run("held Apply requires fingerprint and definition from the same authored rule", func(t *testing.T) {
		in := intent.Snapshot()
		in.InitialAccessLabels = domain.Labels{"custody": "ops"}
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "55000", sqlErr.Code)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		require.Equal(t, "actual finalize", trace.Stage)
		require.NotNil(t, trace.FirstRegistrationApplySources)
		require.Equal(t, 1, *trace.FirstRegistrationApplySources)
		require.Zero(t, result)

		in.InitialAccessLabels = domain.Labels{"classification": "internal"}
		result, trace, err = kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "40001", sqlErr.Code)
		require.Equal(t, "first registration Apply stored origin differs from current role", sqlErr.Message)
		require.Equal(t, "held first registration named bindings", trace.Stage)
		require.Empty(t, trace.FirstRegistrationLabelReceipt)
		require.False(t, trace.Finalized || trace.Authorized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})

	t.Run("empty exact Apply sources still reach the final barrier", func(t *testing.T) {
		in := intent.Snapshot()
		in.InitialAccessLabels = domain.Labels{"visibility": "staff"}
		result, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "resource_registration_initial_labels_prepare_only", sqlErr.ConstraintName)
		require.Equal(t, 1, trace.FirstRegistrationHeldDefinitions)
		require.NotNil(t, trace.FirstRegistrationApplySources)
		require.Zero(t, *trace.FirstRegistrationApplySources)
		require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, before, resourcePublicSnapshot(t, r))
	})
	for _, tc := range []struct {
		name, constraint string
		protected        domain.Labels
	}{
		{"undefined key", "resource_registration_initial_label_definition", domain.Labels{"unrelated": "staff"}},
		{"forbidden value", "resource_registration_initial_label_value", domain.Labels{"team": "ordinary"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := intent.Snapshot()
			in.InitialAccessLabels = tc.protected
			result, trace, err := kanamepg.ProbePrivateFirstRegistrationNamed(ctx, repo, r.bundle, gate, in, true)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "42501", sqlErr.Code)
			require.Equal(t, tc.constraint, sqlErr.ConstraintName)
			require.Nil(t, trace.FirstRegistrationApplySources)
			require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}

	for _, change := range []struct {
		name string
		edit func(*kaname.ResourceDecisionIntent)
	}{
		{"invalid key", func(in *kaname.ResourceDecisionIntent) { in.InitialAccessLabels = domain.Labels{"Bad Key": "value"} }},
		{"versionless", func(in *kaname.ResourceDecisionIntent) { in.Mirror.SourceVersion = time.Time{} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			invalid := intent.Snapshot()
			change.edit(&invalid)
			result, trace, err := kanamepg.ProbePrivateRegistration(ctx, repo, r.bundle, gate, invalid)
			var sqlErr *pgconn.PgError
			require.ErrorAs(t, err, &sqlErr)
			require.Equal(t, "42501", sqlErr.Code)
			require.Equal(t, "resource_registration_initial_labels_shape", sqlErr.ConstraintName)
			require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, before, resourcePublicSnapshot(t, r))
		})
	}

	// Обычная первая регистрация требует установленного пути Grant.
	ordinary := intent.Snapshot()
	ordinary.InitialAccessLabels = nil
	result, trace, err = kanamepg.ProbePrivateRegistration(ctx, repo, r.bundle, gate, ordinary)
	require.ErrorAs(t, err, &sqlErr)
	require.Equal(t, "42501", sqlErr.Code)
	require.Equal(t, "ordinary registration requires the enrolled Grant writer", sqlErr.Message)
	require.Equal(t, "private direct prepare", trace.Stage)
	require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
	require.Zero(t, result)
	require.Equal(t, before, resourcePublicSnapshot(t, r))

	t.Run("ordinary signed registration precludes initial labels on the same coordinate", func(t *testing.T) {
		f := newResourceParticipantFixtureWithGrant(t, true, true)
		uc, _ := f.signedUC(t, nil)
		version := time.Now().UTC().Truncate(time.Microsecond)
		req := f.request(id, version, true)
		resourcePublicRequireNoError(t, uc.Register(f.ctx, req))
		var stored time.Time
		require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT source_version FROM kaname.resource_mirror
 WHERE object_type='vpc.network' AND object_id=$1 AND parent_project_id=$2 AND parent_account_id=$3
   AND access_labels='{}'::jsonb`, id, f.scene.Project, f.scene.Account).Scan(&stored))
		require.True(t, version.Equal(stored))

		protected := intent.Snapshot()
		protected.Tuple.User = req.SubjectId
		protected.Mirror.ParentProjectID = req.ParentProjectId
		protected.Mirror.ParentAccountID = req.ParentAccountId
		protected.Mirror.ParentChain = req.ParentChain
		protected.Mirror.Labels = req.Labels
		protected.Mirror.SourceVersion = version.Add(time.Second)
		afterOrdinary := resourcePublicSnapshot(t, f.r)
		result, trace, err := kanamepg.ProbePrivateRegistration(f.ctx, kanamepg.New(f.r.admin, nil), f.r.bundle, f.gate, protected)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, err, &sqlErr)
		require.Equal(t, "42501", sqlErr.Code)
		require.Equal(t, "resource_registration_initial_labels_shape", sqlErr.ConstraintName)
		require.False(t, trace.Finalized || trace.BodyExecuted || trace.Committed)
		require.Zero(t, result)
		require.Equal(t, afterOrdinary, resourcePublicSnapshot(t, f.r))
	})

	t.Run("enrolled resource holds sources and cannot commit without Grant", func(t *testing.T) {
		// The ordinary tests above deliberately activated the v2 profile.
		// Run the real owner transition before enrolling the v3 executor.
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		shared, _ := fullContractActivate(t, r)
		pool, seat, _ := roleActorFiniteLogin(t, r)
		enrolled := kanamepg.New(pool, nil)
		contract, err := kanamepg.NewFullWriterContract(ctx, enrolled, r.bundle)
		require.NoError(t, err)
		enrolled, err = enrolled.WithFullWriterContract(contract)
		require.NoError(t, err)
		_, err = kanamepg.NewRolePolicyWriters(ctx, shared, enrolled, r.bundle)
		require.NoError(t, err)
		var login string
		var canWrite bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT session_user::text,
 has_table_privilege(session_user,'kaname.object_project_binding','INSERT')`).Scan(&login, &canWrite))
		require.Equal(t, seat, login)
		require.False(t, canWrite)

		first := withApply.Snapshot()
		first.Mirror.ObjectID = id + "-enrolled"
		first.Tuple.Object = "vpc_network:" + first.Mirror.ObjectID
		beforeEnrolled := resourcePublicSnapshot(t, r)
		t.Run("pending commit rolls back", func(t *testing.T) {
			result, trace, err := kanamepg.ProbeEnrolledFirstRegistrationPending(ctx, enrolled, r.bundle, gate, first, false)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Contains(t, []string{"resource body did not complete", "sequence program never finalized"}, pgErr.Message)
			require.Equal(t, "enrolled pending commit", trace.Stage)
			require.True(t, trace.RRClosed && trace.TypedRCEntered && trace.FirstRegistrationIssuerRechecked && trace.FirstRegistrationGrantPending)
			require.False(t, trace.Authorized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, beforeEnrolled, resourcePublicSnapshot(t, r))
		})

		t.Run("missing producer is refused before the clock", func(t *testing.T) {
			result, trace, err := kanamepg.ProbeEnrolledFirstRegistrationPending(ctx, enrolled, r.bundle, gate, first, true)
			var pgErr *pgconn.PgError
			require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "P1034", pgErr.Code)
			require.Equal(t, "producer cohort cardinality changed", pgErr.Message)
			require.Equal(t, "enrolled issuer recheck", trace.Stage)
			require.False(t, trace.FirstRegistrationIssuerRechecked || trace.FirstRegistrationGrantPending || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, beforeEnrolled, resourcePublicSnapshot(t, r))
		})

		t.Run("inconsistent role projection is refused", func(t *testing.T) {
			result, trace, err := kanamepg.ProbeEnrolledFirstRegistrationGrantCheck(ctx, enrolled, r.bundle, gate, first)
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Equal(t, "enrolled checks Grant", trace.Stage)
			require.True(t, trace.FirstRegistrationRoleProjections[readRole.ID])
			require.True(t, trace.FirstRegistrationIssuerRechecked && trace.FirstRegistrationGrantPending)
			require.False(t, trace.Authorized || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, beforeEnrolled, resourcePublicSnapshot(t, r))
		})

		t.Run("revoked linked runtime privilege is refused", func(t *testing.T) {
			quoted := pgx.Identifier{r.role}.Sanitize()
			// The project-binding read is mandatory even when this catalog
			// type does not emit a permanent project-binding INSERT.
			const bindingReadACL = `SELECT has_table_privilege($1, 'kaname.object_project_binding', 'SELECT')`
			var canRead bool
			require.NoError(t, r.admin.QueryRow(ctx, bindingReadACL, r.role).Scan(&canRead))
			require.True(t, canRead)
			_, err := r.admin.Exec(ctx, "REVOKE SELECT ON TABLE kaname.object_project_binding FROM "+quoted)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, "GRANT SELECT ON TABLE kaname.object_project_binding TO "+quoted)
				require.NoError(t, err)
			})
			require.NoError(t, r.admin.QueryRow(ctx, bindingReadACL, r.role).Scan(&canRead))
			require.False(t, canRead)
			result, trace, err := kanamepg.ProbeEnrolledFirstRegistrationPending(ctx, enrolled, r.bundle, gate, first, false)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Equal(t, "registration binding ordinary privileges required", pgErr.Message)
			require.Equal(t, "enrolled prewait", trace.Stage)
			require.False(t, trace.FirstRegistrationGrantPending || trace.BodyExecuted || trace.Committed)
			require.Zero(t, result)
			require.Equal(t, beforeEnrolled, resourcePublicSnapshot(t, r))
		})
	})
}
