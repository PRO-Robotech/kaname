// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

type nativeUserLabelReader struct {
	name, id, bearer string
}

type nativeUserLabelScene struct {
	world       *installationNativeWorld
	target      string
	first, last string
}

// A protected selector and a named grant initially hold the same fact for one
// reader. The other reader of the same User loses access when only that User's
// protected label is changed.
func TestUserAccessLabelsRecipientReadsTwoNativeReplicas(t *testing.T) {
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires an explicitly leased native access-label acceptance job and KANAME_RID_* frozen artifacts")
	}
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{
		boundedPostgres: true,
		operatorOnly:    true,
	})
	ctx, pool := f.given.ctx, f.given.pool
	s := nativeUserLabelScene{world: f, target: string(f.given.user)}
	loses := newNativeUserLabelReader(t, f, "user-label-loses")
	retains := newNativeUserLabelReader(t, f, "user-label-retains")
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)
	s.seedRows(t, loses.id, retains.id)

	authority := s.preparePublication(t)
	a := startNativeAccessLabelReplica(t, f, "user-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor)
	b := startNativeAccessLabelReplica(t, f, "user-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor)
	require.NotEqual(t, a.pid, b.pid)
	replicas := []*nativeAccessLabelReplica{a, b}
	for _, replica := range replicas {
		authority.requireProcessLogins(t, f, replica.name)
		ridAwaitRoleProjectionsAt(t, ctx, replica.process, "user-recipient-labels-"+replica.name)
	}
	awaitNativeAccessLabelBackfill(t, ctx, replicas)
	f.renewOperator(t, ctx)

	s.patch(t, a, b, "internal")
	s.check(t, b, loses, "before grants", false, false)
	s.check(t, b, retains, "before grants", false, false)
	both := []nativeUserLabelReader{loses, retains}
	losing := s.grant(t, a, b, "user_label_selector", both, map[string]string{"classification": "internal"}, s.target)
	controls := s.grant(t, a, b, "user_label_controls", both, nil, s.first, s.last)
	keeping := s.grant(t, a, b, "user_label_independent", []nativeUserLabelReader{retains}, nil, s.target)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var selectorHolders, controlHolders, independentHolders int
		err := pool.QueryRow(ctx, `SELECT
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$1 AND e.member_object_id=$4),
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$2 AND e.member_object_id=ANY($5::text[])),
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$3 AND e.member_object_id=$4 AND e.fga_user=$6)
 FROM ONLY kaname.access_binding_emitted_tuples e
 WHERE e.source='member' AND e.member_object_type='iam.user' AND e.relation='v_get'
  AND e.binding_id=ANY($7::text[]) AND e.fga_user=ANY($8::text[])
  AND e.object='iam_user:'||e.member_object_id`, losing, controls, keeping, s.target, []string{s.first, s.last},
			"user:"+retains.id, []string{losing, controls, keeping}, []string{"user:" + loses.id, "user:" + retains.id}).
			Scan(&selectorHolders, &controlHolders, &independentHolders)
		assert.NoError(c, err)
		assert.Equal(c, 2, selectorHolders)
		assert.Equal(c, 4, controlHolders)
		assert.Equal(c, 1, independentHolders)
	}, 45*time.Second, 50*time.Millisecond, "the two target holders and the control grants must materialize")

	beforeLoses := []string{s.first, s.target, s.last, loses.id}
	beforeRetains := []string{s.first, s.target, s.last, retains.id}
	s.check(t, b, loses, "before revoke", true, false)
	s.check(t, b, retains, "before revoke", true, false)
	oldLoses := s.list(t, b, loses, "before revoke", "", beforeLoses, false)
	oldRetains := s.list(t, b, retains, "before revoke", "", beforeRetains, false)
	require.NotEmpty(t, oldLoses)
	require.NotEmpty(t, oldRetains)
	s.list(t, b, loses, "original continuation before revoke", oldLoses, beforeLoses[1:], false)
	s.list(t, b, retains, "original continuation before revoke", oldRetains, beforeRetains[1:], false)

	s.patch(t, b, a, "public")
	acknowledged := time.Now()
	afterLoses := []string{s.first, s.last, loses.id}
	s.list(t, a, loses, "acknowledged revoke with original continuation", oldLoses, afterLoses[1:], true)
	s.check(t, a, loses, "acknowledged revoke", false, true)
	s.list(t, a, loses, "acknowledged revoke from first page", "", afterLoses, true)
	s.check(t, a, retains, "acknowledged revoke", true, false)
	s.list(t, a, retains, "acknowledged revoke with surviving holder", oldRetains, beforeRetains[1:], false)
	s.list(t, a, retains, "acknowledged revoke from first page", "", beforeRetains, false)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var converged bool
		err := pool.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.user' AND root_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$2
  AND member_object_type='iam.user' AND member_object_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=$1
  AND subject=$4 AND relation IN ('viewer','v_get','v_list'))
 AND EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$3
  AND member_object_type='iam.user' AND member_object_id=$1 AND relation='v_get' AND fga_user=$5)
 AND EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=$1
  AND subject=$5 AND relation='viewer')`,
			s.target, losing, keeping, "user:"+loses.id, "user:"+retains.id).Scan(&converged)
		assert.NoError(c, err)
		assert.True(c, converged)
	}, 45*time.Second, 50*time.Millisecond, "reconcile must remove the lost holder and keep the independent one")

	for _, replica := range replicas {
		s.check(t, replica, loses, "converged", false, false)
		s.check(t, replica, retains, "converged", true, false)
		s.list(t, replica, loses, "converged", "", afterLoses, false)
		s.list(t, replica, loses, "converged from original continuation", oldLoses, afterLoses[1:], false)
		s.list(t, replica, retains, "converged", "", beforeRetains, false)
		s.list(t, replica, retains, "converged from original continuation", oldRetains, beforeRetains[1:], false)
		replica.assertContinuing(t)
	}
	rid08Write(t, f.session.Root, "access-label-user-recipient-observations", map[string]any{
		"schema_version": 1, "scenario": "user-access-label-recipient-reads",
		"binary_sha256": f.session.BinarySHA256, "migrator_sha256": nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR")),
		"replicas":  []nativeAccessLabelReplicaObservation{a.observation(t), b.observation(t)},
		"page_size": 1, "revoke_acknowledged_at": acknowledged.UTC(),
		"losing_reader_before_ids": beforeLoses, "losing_reader_after_ids": afterLoses,
		"surviving_reader_before_and_after_ids":            beforeRetains,
		"original_continuations_verified_on_both_replicas": true,
		"reconciler_barrier":                               false,
	})
}

func newNativeUserLabelReader(t *testing.T, f *installationNativeWorld, name string) nativeUserLabelReader {
	t.Helper()
	person := &ceremonyWorld{t: t, id: name, ctx: f.given.ctx, pool: f.given.pool,
		logs: &lockedBuffer{}, clientAudiences: []string{"https://kaname.local"}}
	person.seedPerson()
	person.markPerson()
	person.session = person.seedSession("2")
	person.ic1 = person.seedClient(name, domain.InteractiveClientActive, []string{lineA1R})
	given := nativeAccessLabelGiven{reader: person}
	return nativeUserLabelReader{name: name, id: string(person.user), bearer: given.readerBearer(t, f)}
}

func (s *nativeUserLabelScene) seedRows(t *testing.T, readers ...string) {
	t.Helper()
	f := s.world
	ctx, pool := f.given.ctx, f.given.pool
	seedNativeAccessLabelAccountFacts(t, f)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var created time.Time
	require.NoError(t, tx.QueryRow(ctx, `SELECT created_at FROM ONLY kaname.users WHERE id=$1`, s.target).Scan(&created))
	s.first, s.last = ids.NewID(domain.PrefixUser), ids.NewID(domain.PrefixUser)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.users
 (id,account_id,external_id,email,display_name,invite_status,created_at,email_verified_at) VALUES
 ($1,$3,$1,$1||'@example.test','first control','ACTIVE',$4,now()),
 ($2,$3,$2,$2||'@example.test','last control','ACTIVE',$5,now())`, s.first, s.last, f.tenantID,
		created.Add(-time.Microsecond), created.Add(time.Microsecond))
	require.NoError(t, err)
	activewayin.Seed(t, ctx, tx)
	for _, id := range readers {
		_, err = tx.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
 VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE')`, id, f.tenantID)
		require.NoError(t, err)
	}
	people := append([]string{s.first, s.target, s.last}, readers...)
	tuples := make([]service.RelationTuple, 0, len(people))
	for _, id := range people {
		tuples = append(tuples, service.RelationTuple{User: "account:" + f.tenantID, Relation: "account", Object: "iam_user:" + id})
	}
	var active int
	require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.memberships
 WHERE user_id=ANY($1::text[]) AND account_id=$2 AND state='ACTIVE'`, people, f.tenantID).Scan(&active))
	require.Equal(t, len(people), active)
	var ordered []string
	require.NoError(t, tx.QueryRow(ctx, `SELECT array_agg(id ORDER BY created_at,id) FROM ONLY kaname.users
 WHERE id=ANY($1::text[])`, people).Scan(&ordered))
	require.Len(t, ordered, len(people))
	require.Equal(t, people[:3], ordered[:3], "the original cursor must fall before the target and the last control")
	require.ElementsMatch(t, readers, ordered[3:])
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, tuples))
	require.NoError(t, tx.Commit(ctx))
}

func (s nativeUserLabelScene) preparePublication(t *testing.T) nativeAccessLabelAuthority {
	t.Helper()
	f := s.world
	ctx, pool := f.given.ctx, f.given.pool
	owner := kanamepg.New(pool, nil)
	definition, err := owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
		Account: f.tenantID, Module: "iam", Resource: "user", Key: "classification", Values: []string{"internal", "public"},
	})
	require.NoError(t, err)
	_, bundle := fullStartupTestBundle(t, ctx, pool)
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, bundle))
	_, err = owner.IssueInitialAccessLabelApply(ctx, kanamepg.InitialAccessLabelApply{
		Account: f.tenantID, DefinitionID: domain.AccessLabelDefinitionID(definition.ID), ExpectedRevision: definition.Revision,
	}, bundle)
	require.NoError(t, err)
	ownerFile := filepath.Join(f.session.Root, "user-publication-owner.yaml")
	require.NoError(t, os.WriteFile(ownerFile, []byte("{}\n"), 0600))
	migrator := os.Getenv("KANAME_RID_MIGRATOR")
	_ = publicationNativeDigest(t, migrator)
	bootstrap := startPublicationOwnerCommand(t, ctx, f.session.Root, "user-publication", publicationNativeEnvironment(f.session.Environment,
		map[string]string{"KANAME_CONFIG_PATH": ownerFile}), migrator, "authority-bundle", "bootstrap-publication", "--image-only")
	bootstrap.await(t, 90*time.Second)

	runtime := provisionNativeRuntime(t, f, filepath.Join(f.session.Root, "user-runtime-grants.log"))
	executor := runtime.Copy()
	executor.User, executor.Password = fullStartupRestrictedLogin(t, ctx, pool)
	f.secrets = append(f.secrets, executor.Password)
	_, err = pool.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtime.User, executor.User)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `SELECT kaname.authority_metadata_user_install_v1($1::regrole,$2::regrole,true)`, runtime.User, executor.User)
	require.NoError(t, err)
	authority := newNativeAccessLabelAuthority(t, f, runtime, executor)
	authority.stagePublishedModuleSeed(t, f, "--image-only")
	return authority
}

func (s nativeUserLabelScene) mutate(t *testing.T, writer, observer *nativeAccessLabelReplica, method, path string, body any) installruntime.Operation {
	t.Helper()
	ctx, cancel := context.WithTimeout(s.world.given.ctx, 30*time.Second)
	defer cancel()
	bearer := s.world.operator.Bearer()
	var reply struct {
		installruntime.Operation
		Code int `json:"code"`
	}
	code, err := writer.wire.JSON(ctx, method, path, bearer, body, &reply)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, "%s %s via %s, gRPC %d", method, path, writer.name, reply.Code)
	require.NotEmpty(t, reply.ID)
	op, err := observer.wire.AwaitOperation(ctx, bearer, installruntime.Operation{ID: reply.ID})
	if err != nil && op.Error != nil {
		recordNativeAccessLabelMutationFailure(t, s.world, method+" "+path, op.ID)
	}
	require.NoError(t, err, "%s %s Operation via %s", method, path, observer.name)
	require.True(t, op.Done)
	return op
}

func (s nativeUserLabelScene) patch(t *testing.T, writer, observer *nativeAccessLabelReplica, value string) {
	t.Helper()
	path := "/iam/v1/users/" + url.PathEscape(s.target)
	op := s.mutate(t, writer, observer, http.MethodPatch, path, map[string]any{
		"userId": s.target, "updateMask": "accessLabels", "accessLabels": map[string]string{"classification": value},
	})
	var response, metadata anypb.Any
	require.NoError(t, protojson.Unmarshal(op.Response, &response))
	require.NoError(t, protojson.Unmarshal(op.Metadata, &metadata))
	var user iamv1.User
	var update iamv1.UpdateUserMetadata
	require.NoError(t, response.UnmarshalTo(&user))
	require.NoError(t, metadata.UnmarshalTo(&update))
	require.Equal(t, s.target, user.GetId())
	require.Equal(t, map[string]string{"classification": value}, user.GetAccessLabels())
	require.True(t, update.GetProtectedLabels())
	require.Equal(t, s.world.tenantID, update.GetAccountId())
}

func (s nativeUserLabelScene) grant(t *testing.T, a, b *nativeAccessLabelReplica, name string, readers []nativeUserLabelReader, selector map[string]string, ids ...string) string {
	t.Helper()
	account := s.world.tenantID
	rule := map[string]any{"module": "iam", "resources": []string{"user"}, "verbs": []string{"get", "list"}}
	if selector != nil {
		rule["matchAccessLabels"] = selector
	}
	op := s.mutate(t, a, b, http.MethodPost, "/iam/v1/roles", map[string]any{
		"name": name, "definitionTier": map[string]string{"tierType": "iam.account", "tierId": account}, "rules": []any{rule},
	})
	var role struct {
		ID string `json:"roleId"`
	}
	require.NoError(t, json.Unmarshal(op.Metadata, &role))
	require.NotEmpty(t, role.ID)
	targets := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		targets = append(targets, map[string]string{"type": "iam.user", "id": id})
	}
	subjects := make([]map[string]string, 0, len(readers))
	for _, reader := range readers {
		subjects = append(subjects, map[string]string{"type": "SUBJECT_TYPE_USER", "id": reader.id})
	}
	op = s.mutate(t, a, b, http.MethodPost, "/iam/v1/accessBindings", map[string]any{
		"subjects": subjects, "roleId": role.ID, "scopeType": "iam.account", "scopeId": account,
		"target": map[string]any{"resources": map[string]any{"resources": targets}},
	})
	var binding struct {
		ID string `json:"accessBindingId"`
	}
	require.NoError(t, json.Unmarshal(op.Metadata, &binding))
	require.NotEmpty(t, binding.ID)
	return binding.ID
}

func (s nativeUserLabelScene) check(t *testing.T, replica *nativeAccessLabelReplica, reader nativeUserLabelReader, stage string, allowed, pending bool) {
	t.Helper()
	for _, probe := range []struct{ action, relation string }{
		{"iam.users.get", ""},
		{"iam.users.get", "v_get"},
		{"iam.user.list", "v_list"},
		{"iam.users.get", "viewer"},
	} {
		body := map[string]any{"subject": "user:" + reader.id, "action": probe.action,
			"resource": map[string]string{"type": "iam_user", "id": s.target}}
		if probe.relation != "" {
			body["requiredRelation"] = probe.relation
		}
		var result struct {
			Allowed bool `json:"allowed"`
			Code    int  `json:"code"`
		}
		code, err := replica.wire.JSON(s.world.given.ctx, http.MethodPost, "/iam/v1/authorize:check", reader.bearer, body, &result)
		require.NoError(t, err, "%s %s %v", stage, replica.name, probe)
		if pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), result.Code)
			require.False(t, result.Allowed)
			t.Logf("USER_LABEL_CHECK stage=%q replica=%s reader=%s action=%s relation=%q http=%d", stage, replica.name, reader.name, probe.action, probe.relation, code)
			continue
		}
		require.Equal(t, http.StatusOK, code, "%s %s %v, gRPC %d", stage, replica.name, probe, result.Code)
		require.Equal(t, allowed, result.Allowed, "%s %s %v", stage, replica.name, probe)
		t.Logf("USER_LABEL_CHECK stage=%q replica=%s reader=%s action=%s relation=%q http=%d allowed=%t",
			stage, replica.name, reader.name, probe.action, probe.relation, code, result.Allowed)
	}
}

func (s nativeUserLabelScene) list(t *testing.T, replica *nativeAccessLabelReplica, reader nativeUserLabelReader, stage, token string, want []string, pending bool) string {
	t.Helper()
	query := url.Values{"accountId": {s.world.tenantID}, "pageSize": {"1"}}
	seen := map[string]bool{token: true}
	var firstToken string
	read := 0
	for page := 1; ; page++ {
		if token != "" {
			query.Set("pageToken", token)
		}
		var response struct {
			Users []struct {
				ID string `json:"id"`
			} `json:"users"`
			Next string `json:"nextPageToken"`
			Code int    `json:"code"`
		}
		code, err := replica.wire.JSON(s.world.given.ctx, http.MethodGet, "/iam/v1/users?"+query.Encode(), reader.bearer, nil, &response)
		require.NoError(t, err, "%s %s User.List", stage, replica.name)
		if pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), response.Code)
			require.Empty(t, response.Users)
			require.Empty(t, response.Next)
			t.Logf("USER_LABEL_LIST stage=%q replica=%s reader=%s pages=%d rows=%d http=%d", stage, replica.name, reader.name, page, read, code)
			return firstToken
		}
		require.Equal(t, http.StatusOK, code, "%s %s User.List, gRPC %d", stage, replica.name, response.Code)
		require.LessOrEqual(t, len(response.Users), 1, "%s User.List exceeded pageSize=1", stage)
		for _, user := range response.Users {
			require.Less(t, read, len(want), "%s User.List returned an unexpected User", stage)
			require.Equal(t, want[read], user.ID, "%s User.List authorization and cursor order", stage)
			read++
		}
		if page == 1 {
			firstToken = response.Next
		}
		if response.Next == "" {
			require.Equal(t, len(want), read, "%s %s User.List ended early", stage, replica.name)
			t.Logf("USER_LABEL_LIST stage=%q replica=%s reader=%s pages=%d rows=%d http=%d", stage, replica.name, reader.name, page, read, code)
			return firstToken
		}
		require.Len(t, response.Users, 1, "%s User.List token after an empty page", stage)
		require.False(t, seen[response.Next], "%s User.List repeated a continuation token", stage)
		seen[response.Next] = true
		token = response.Next
	}
}
