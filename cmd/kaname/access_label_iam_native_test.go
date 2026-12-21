// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type nativeIAMLabelType struct {
	name, resource, model, collection, verb, relation string
}

type nativeIAMLabelScene struct {
	world           *installationNativeWorld
	writer, reader  *nativeAccessLabelReplica
	subject, bearer string
}

type nativeIAMLabelState struct {
	ID           string            `json:"id"`
	Labels       map[string]string `json:"labels"`
	AccessLabels map[string]string `json:"accessLabels"`
}

type nativeIAMLabelReceipt struct {
	Target, Empty, Losing, Keeping string
	Controls                       []string
	Before, After                  []string
	AfterChangeNS                  int64
}

// The same selector and revocation sequence applies to each of the four IAM
// stores. All changes and observations go through the two release listeners.
func TestAccessLabelsIAMNativeReplicas(t *testing.T) {
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires the leased native access-label acceptance job and frozen KANAME_RID_* artifacts")
	}
	cases := []nativeIAMLabelType{
		{"service_account", "serviceAccount", "iam_service_account", "serviceAccounts", "get", "v_get"},
		{"group", "group", "iam_group", "groups", "get", "v_get"},
		{"role", "role", "iam_role", "roles", "list", "v_list"},
		{"binding", "accessBinding", "iam_access_binding", "accessBindings", "get", "v_get"},
	}
	given := &nativeAccessLabelGiven{subjectCount: 1}
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{boundedPostgres: true, accessLabelGiven: given})
	s := nativeIAMLabelScene{world: f, subject: given.subjects[0], bearer: given.readerBearer(t, f)}
	ctx := f.given.ctx
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)

	migrations, migrationHead := nativeAccessLabelMigrationRows(t, f)
	owner := kanamepg.New(f.given.pool, nil)
	resources := make([]string, 0, len(cases))
	for _, kind := range cases {
		// This key is known and carries a valid value. It has no Apply grant.
		_, err := owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
			Account: f.tenantID, Module: "iam", Resource: kind.resource, Key: "restricted", Values: []string{"yes"},
		})
		require.NoError(t, err)
		resources = append(resources, kind.resource)
	}
	authority := given.authority
	nativeAccessLabelBootstrap(t, f, authority, resources...)
	// Group metadata enrollment does not install the separately guarded
	// Group.Create command. Install it under the owner drain before startup.
	require.NoError(t, pgx.BeginFunc(ctx, f.given.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`,
			authority.runtime.User, authority.executor.User)
		return err
	}))
	s.writer = startNativeAccessLabelReplica(t, f, "writer-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor)
	s.reader = startNativeAccessLabelReplica(t, f, "reader-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor)
	require.NotEqual(t, s.writer.pid, s.reader.pid)
	for _, replica := range []*nativeAccessLabelReplica{s.writer, s.reader} {
		authority.requireProcessLogins(t, f, replica.name)
		ridAwaitRoleProjectionsAt(t, ctx, replica.process, "iam-labels-"+replica.name)
	}
	awaitNativeAccessLabelBackfill(t, ctx, []*nativeAccessLabelReplica{s.writer, s.reader})
	f.renewOperator(t, ctx)

	receipts := make(map[string]nativeIAMLabelReceipt, len(cases))
	for _, kind := range cases {
		t.Run(kind.name, func(t *testing.T) {
			receipts[kind.resource] = s.exerciseType(t, kind)
		})
	}
	after, headAfter := nativeAccessLabelMigrationRows(t, f)
	require.Equal(t, migrationHead, headAfter)
	require.Equal(t, migrations, after)
	rid08Write(t, f.session.Root, "access-label-iam-observations", map[string]any{
		"schema_version": 1, "scenario": "iam-access-label-revoke-through-actual-read-routes",
		"binary_sha256": f.session.BinarySHA256, "migrator_sha256": nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR")),
		"migration_head": migrationHead, "migration_rows_unchanged": true,
		"replicas":  []nativeAccessLabelReplicaObservation{s.writer.observation(t), s.reader.observation(t)},
		"resources": receipts,
	})
}

func (s nativeIAMLabelScene) exerciseType(t *testing.T, kind nativeIAMLabelType) nativeIAMLabelReceipt {
	t.Helper()
	ordinary := map[string]string{"team": "before", "keep": "yes", "native_iam": "probe"}
	match := map[string]string{"team": "before", "keep": "yes"}
	changed := map[string]string{"team": "after", "keep": "yes"}
	controlA := s.create(t, kind, "control_a", ordinary, changed)
	target := s.create(t, kind, "target", ordinary, match)
	controlB := s.create(t, kind, "control_b", ordinary, changed)
	empty := s.create(t, kind, "empty", ordinary, nil)

	controls := []string{controlA, controlB}
	visible := []string{controlA, target, controlB}
	losing := s.grant(t, kind, "losing", match, append([]string{empty}, visible...))
	keeping := s.grant(t, kind, "keeping", map[string]string{"keep": "yes"}, controls)
	require.NotEqual(t, losing, keeping)
	s.awaitChecks(t, kind, visible, []string{empty})
	s.requireMaps(t, kind, target, s.bearer, ordinary, match)
	s.requireMaps(t, kind, empty, s.world.operator.Bearer(), ordinary, nil)
	require.True(t, s.subjectListed(t, kind, target), "ListSubjects must see the selected reader")
	before := s.list(t, kind, "", false)
	require.ElementsMatch(t, visible, before)

	path := "/iam/v1/" + kind.collection + "/" + url.PathEscape(target)
	s.operation(t, http.MethodPatch, path, map[string]any{
		"updateMask": "labels,accessLabels", "labels": map[string]string{"native_iam": "refused"},
		"accessLabels": map[string]string{"restricted": "yes"},
	}, codes.PermissionDenied)
	s.requireMaps(t, kind, target, s.world.operator.Bearer(), ordinary, match)

	s.operation(t, http.MethodPatch, path, map[string]any{"updateMask": "accessLabels", "accessLabels": changed}, codes.OK)
	ack := time.Now()
	status, code, allowed, err := s.check(s.world.given.ctx, kind, target)
	require.NoError(t, err)
	require.False(t, allowed, "an acknowledged protected-label change cannot leave the old allow visible")
	if status == http.StatusServiceUnavailable {
		require.Equal(t, int(codes.Unavailable), code)
	} else {
		require.Equal(t, http.StatusOK, status)
	}
	for _, control := range controls {
		status, _, allowed, err := s.check(s.world.given.ctx, kind, control)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status)
		require.True(t, allowed, "independent controls remain visible during revoke")
	}
	s.list(t, kind, target, true)
	s.awaitChecks(t, kind, controls, []string{target, empty})
	// The point verdict can settle before the worker finishes the generation
	// that List needs to judge a full page.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var settled bool
		err := s.world.given.pool.QueryRow(s.world.given.ctx, `SELECT
 NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type=$1 AND root_id=$2)
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE binding_id=$3
   AND object_type=$1 AND object_id=$2 AND live AND verification_status='ACTIVE')
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$3
   AND member_object_type=$1 AND member_object_id=$2)`, "iam."+kind.resource, target, losing).Scan(&settled)
		assert.NoError(c, err)
		assert.True(c, settled, "native worker must finish the %s generation and remove the revoked member", kind.resource)
	}, defaultBindingConvergeInterval, 200*time.Millisecond)
	after := s.list(t, kind, target, false)
	require.ElementsMatch(t, controls, after)
	require.False(t, s.subjectListed(t, kind, target), "ListSubjects must stop reporting the revoked reader")
	elapsed := time.Since(ack).Nanoseconds()
	s.requireMaps(t, kind, target, s.world.operator.Bearer(), ordinary, changed)

	s.operation(t, http.MethodPatch, path, map[string]any{"updateMask": "accessLabels"}, codes.OK)
	s.requireMaps(t, kind, target, s.world.operator.Bearer(), ordinary, nil)
	s.awaitChecks(t, kind, controls, []string{target, empty})
	s.writer.assertContinuing(t)
	s.reader.assertContinuing(t)
	return nativeIAMLabelReceipt{Target: target, Empty: empty, Losing: losing, Keeping: keeping,
		Controls: controls, Before: before, After: after, AfterChangeNS: elapsed}
}

func (s nativeIAMLabelScene) create(t *testing.T, kind nativeIAMLabelType, tag string, labels, accessLabels map[string]string) string {
	t.Helper()
	roleName := "native_iam_" + kind.name + "_" + tag
	switch kind.resource {
	case "role":
		return s.role(t, roleName, "account", "get", nil, labels, accessLabels)
	case "accessBinding":
		// Carrier grants give the operator a permission it already holds. Each has
		// its own role and is separate from the grants whose selectors we test.
		role := s.role(t, roleName, "account", "get", nil, nil, nil)
		return s.bind(t, role, s.world.operator.UserID(), "account", []string{s.world.tenantID}, labels, accessLabels)
	default:
		op := s.operation(t, http.MethodPost, "/iam/v1/"+kind.collection, map[string]any{
			"name": strings.ReplaceAll(roleName, "_", "-"), "accountId": s.world.tenantID, "labels": labels, "accessLabels": accessLabels,
		}, codes.OK)
		return s.world.ridOperatorID(t, op)
	}
}

func (s nativeIAMLabelScene) grant(t *testing.T, kind nativeIAMLabelType, tag string, match map[string]string, ids []string) string {
	t.Helper()
	name := "native_iam_" + kind.name + "_" + tag
	return s.bind(t, s.role(t, name, kind.resource, kind.verb, match, nil, nil), s.subject, kind.resource, ids, nil, nil)
}

func (s nativeIAMLabelScene) role(t *testing.T, name, resource, verb string, match, labels, accessLabels map[string]string) string {
	t.Helper()
	rule := map[string]any{"module": "iam", "resources": []string{resource}, "verbs": []string{verb}}
	if len(match) > 0 {
		rule["matchAccessLabels"] = match
	}
	op := s.operation(t, http.MethodPost, "/iam/v1/roles", map[string]any{
		"name": name, "definitionTier": map[string]string{"tierType": "iam.account", "tierId": s.world.tenantID},
		"rules": []any{rule}, "labels": labels, "accessLabels": accessLabels,
	}, codes.OK)
	return s.world.ridOperatorID(t, op)
}

func (s nativeIAMLabelScene) bind(t *testing.T, role, subject, resource string, ids []string, labels, accessLabels map[string]string) string {
	t.Helper()
	targets := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		targets = append(targets, map[string]string{"type": "iam." + resource, "id": id})
	}
	op := s.operation(t, http.MethodPost, "/iam/v1/accessBindings", map[string]any{
		"roleId": role, "scopeType": "iam.account", "scopeId": s.world.tenantID,
		"subjects": []map[string]string{{"type": "SUBJECT_TYPE_USER", "id": subject}},
		"target":   map[string]any{"resources": map[string]any{"resources": targets}},
		"labels":   labels, "accessLabels": accessLabels,
	}, codes.OK)
	return s.world.ridOperatorID(t, op)
}

func (s nativeIAMLabelScene) operation(t *testing.T, method, path string, body any, want codes.Code) installruntime.Operation {
	t.Helper()
	return nativeAccessLabelOperation(t, s.world, s.writer.wire, s.reader.wire, method, path, body, want)
}

func nativeAccessLabelOperation(t *testing.T, world *installationNativeWorld, writer, reader *installruntime.Wire, method, path string, body any, want codes.Code) installruntime.Operation {
	t.Helper()
	ctx, cancel := context.WithTimeout(world.given.ctx, 30*time.Second)
	defer cancel()
	bearer := world.operator.Bearer()
	var unappliedID string
	for {
		var raw json.RawMessage
		status, err := writer.JSON(ctx, method, path, bearer, body, &raw)
		require.NoError(t, err, "%s %s", method, path)
		if want == codes.PermissionDenied && status == http.StatusForbidden {
			var refusal struct{ Code int }
			require.NoError(t, json.Unmarshal(raw, &refusal))
			require.Equal(t, int(want), refusal.Code)
			return installruntime.Operation{}
		}
		require.Equal(t, http.StatusOK, status, "%s %s", method, path)
		var op installruntime.Operation
		require.NoError(t, json.Unmarshal(raw, &op))
		require.NotEmpty(t, op.ID)
		if unappliedID != "" {
			require.NotEqual(t, unappliedID, op.ID, "retry must submit a new operation")
			t.Logf("ACCESS_LABEL_OPERATION_RETRY method=%s path=%s unapplied=%s submitted=%s code=%d",
				method, path, unappliedID, op.ID, codes.Aborted)
		}
		op, err = reader.AwaitOperation(ctx, bearer, installruntime.Operation{ID: op.ID})
		if want == codes.PermissionDenied {
			require.Error(t, err)
			require.True(t, op.Done)
			require.NotNil(t, op.Error)
			require.Equal(t, int(want), op.Error.Code)
			return op
		}
		// The terminal rollback verdict permits one new submission. Reusing an
		// operation, retrying an ambiguous failure, or repeating a refusal is unsafe.
		if unappliedID == "" && want == codes.OK && ctx.Err() == nil && err != nil &&
			op.Done && op.Error != nil && op.Error.Code == int(codes.Aborted) &&
			len(op.Response) == 0 && op.Error.Message == iamerr.SerializationConflictTerminalText {
			unappliedID = op.ID
			continue
		}
		if err != nil && op.Error != nil {
			recordNativeAccessLabelMutationFailure(t, world, method+" "+path, op.ID)
		}
		require.NoError(t, err, "%s %s", method, path)
		return op
	}
}

func (s nativeIAMLabelScene) requireMaps(t *testing.T, kind nativeIAMLabelType, id, bearer string, labels, accessLabels map[string]string) {
	t.Helper()
	var got nativeIAMLabelState
	path := "/iam/v1/" + kind.collection + "/" + url.PathEscape(id)
	status, err := s.reader.wire.JSON(s.world.given.ctx, http.MethodGet, path, bearer, nil, &got)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, id, got.ID)
	require.Equal(t, labels, got.Labels)
	if len(accessLabels) == 0 {
		require.Empty(t, got.AccessLabels)
	} else {
		require.Equal(t, accessLabels, got.AccessLabels)
	}
}

func (s nativeIAMLabelScene) check(ctx context.Context, kind nativeIAMLabelType, id string) (int, int, bool, error) {
	var response struct {
		Code    int
		Allowed bool
	}
	status, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", s.bearer, map[string]any{
		"subject": "user:" + s.subject, "action": "iam." + kind.resource + "." + kind.verb, "requiredRelation": kind.relation,
		"resource": map[string]string{"type": kind.model, "id": id},
	}, &response)
	return status, response.Code, response.Allowed, err
}

func (s nativeIAMLabelScene) awaitChecks(t *testing.T, kind nativeIAMLabelType, allowed, denied []string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		ctx, cancel := context.WithTimeout(s.world.given.ctx, 2*time.Second)
		defer cancel()
		for _, ids := range []struct {
			items []string
			allow bool
		}{{allowed, true}, {denied, false}} {
			for _, id := range ids.items {
				status, _, result, err := s.check(ctx, kind, id)
				assert.NoError(c, err)
				assert.Equal(c, http.StatusOK, status, id)
				assert.Equal(c, ids.allow, result, id)
			}
		}
	}, defaultBindingConvergeInterval, 200*time.Millisecond, "Check did not settle to the expected %s decisions", kind.resource)
}

func (s nativeIAMLabelScene) list(t *testing.T, kind nativeIAMLabelType, revoked string, pending bool) []string {
	t.Helper()
	query := url.Values{"accountId": {s.world.tenantID}, "pageSize": {"1"}, "filter": {`labels.native_iam = "probe"`}}
	seen, tokens := map[string]bool{}, map[string]bool{}
	var ids []string
	for {
		var page map[string]json.RawMessage
		status, err := s.reader.wire.JSON(s.world.given.ctx, http.MethodGet, "/iam/v1/"+kind.collection+"?"+query.Encode(), s.bearer, nil, &page)
		require.NoError(t, err)
		if pending && status == http.StatusServiceUnavailable {
			require.JSONEq(t, "14", string(page["code"]))
			require.NotContains(t, page, "nextPageToken")
			require.NotContains(t, page, kind.collection)
			return ids
		}
		require.Equal(t, http.StatusOK, status, kind.collection)
		if raw := page[kind.collection]; len(raw) != 0 {
			var rows []nativeIAMLabelState
			require.NoError(t, json.Unmarshal(raw, &rows))
			require.LessOrEqual(t, len(rows), 1)
			for _, row := range rows {
				require.NotEmpty(t, row.ID)
				require.NotEqual(t, revoked, row.ID, "List leaked an acknowledged revoke")
				require.False(t, seen[row.ID], "List repeated a row")
				seen[row.ID] = true
				ids = append(ids, row.ID)
			}
		}
		raw := page["nextPageToken"]
		if len(raw) == 0 {
			return ids
		}
		var next string
		require.NoError(t, json.Unmarshal(raw, &next))
		if next == "" {
			return ids
		}
		require.False(t, tokens[next], "List repeated a continuation token")
		tokens[next] = true
		query.Set("pageToken", next)
	}
}

func (s nativeIAMLabelScene) subjectListed(t *testing.T, kind nativeIAMLabelType, id string) bool {
	t.Helper()
	tokens, subjects := map[string]bool{}, map[string]bool{}
	for token := ""; ; {
		var page struct {
			Subjects      []string
			NextPageToken string
		}
		require.False(t, tokens[token], "ListSubjects repeated a continuation token")
		tokens[token] = true
		status, err := s.reader.wire.JSON(s.world.given.ctx, http.MethodPost, "/iam/v1/authorize:listSubjects", s.world.operator.Bearer(), map[string]any{
			"resource": map[string]string{"type": kind.model, "id": id}, "action": "iam." + kind.resource + "." + kind.verb,
			"subjectTypeFilter": "user", "pageSize": 1, "pageToken": token,
		}, &page)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status)
		require.LessOrEqual(t, len(page.Subjects), 1)
		for _, subject := range page.Subjects {
			require.False(t, subjects[subject], "ListSubjects repeated a subject")
			subjects[subject] = true
		}
		token = page.NextPageToken
		if token == "" {
			return subjects["user:"+s.subject]
		}
	}
}
