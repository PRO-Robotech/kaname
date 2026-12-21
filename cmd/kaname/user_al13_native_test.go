// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto/toproto"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestUserMetadataAndSecondFactorResetTwoNativeReplicas(t *testing.T) {
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires the leased native access-label acceptance job and KANAME_RID_* frozen artifacts")
	}
	f := newInstallationNativeWorldConfigured(t, 7200, "5m", false, false, nativeWorldOptions{
		boundedPostgres: true,
		operatorOnly:    true,
	})
	ctx, pool := f.given.ctx, f.given.pool
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)

	target := seedNativeAL13Target(t, f)
	scene := nativeUserLabelScene{world: f, target: string(target.user)}
	authority := scene.preparePublication(t)
	_, err = pool.Exec(ctx, `SELECT kaname.authority_reset_second_factor_full_install_v1($1::regrole,$2::regrole,true)`,
		authority.runtime.User, authority.executor.User)
	require.NoError(t, err)

	a := startNativeAccessLabelReplica(t, f, "user-al13-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor)
	b := startNativeAccessLabelReplica(t, f, "user-al13-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor)
	require.NotEqual(t, a.pid, b.pid)
	replicas := []*nativeAccessLabelReplica{a, b}
	for _, replica := range replicas {
		authority.requireProcessLogins(t, f, replica.name)
		ridAwaitRoleProjectionsAt(t, ctx, replica.process, replica.name)
	}
	awaitNativeAccessLabelBackfill(t, ctx, replicas)
	f.renewOperator(t, ctx)
	require.NotEqual(t, scene.target, f.operator.UserID())
	targetCredential := nativeAccessLabelGiven{reader: target}
	targetBearer := targetCredential.readerBearer(t, f)
	tokenObserved := time.Now()
	for _, replica := range replicas {
		checkNativeAL13Bearer(t, ctx, replica, scene.target, targetBearer)
	}
	owner := kanamepg.New(pool, nil)
	published, err := owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	installNativeAL13AuditInsertObserver(t, ctx, pool)

	before := readNativeAL13State(t, ctx, scene)
	require.Equal(t, 2, before.activeFactors)
	require.Positive(t, before.liveSessions)
	require.JSONEq(t, `[null,null]`, before.cutoffs)

	path, patch := scene.labelPatchRequest("internal")
	patch["labels"] = map[string]string{"team": "green"}
	patch["updateMask"] = "labels,accessLabels"
	updated := scene.mutate(t, a, b, http.MethodPatch, path, patch)
	var updateMetadata iamv1.UpdateUserMetadata
	updatedUser := decodeNativeAL13Result(t, f.ridOperatorPrimary(t, updated), &updateMetadata)
	require.True(t, proto.Equal(&iamv1.UpdateUserMetadata{UserId: scene.target, AccountId: f.tenantID, ProtectedLabels: true}, &updateMetadata))
	require.Equal(t, scene.target, updatedUser.GetId())
	require.Equal(t, map[string]string{"team": "green"}, updatedUser.GetLabels())
	require.Equal(t, map[string]string{"classification": "internal"}, updatedUser.GetAccessLabels())
	canonical := readNativeAL13User(t, ctx, owner, target.user, updatedUser)
	updateXID := requireNativeAL13UpdateCommit(t, ctx, scene, updated.ID, canonical)

	afterUpdate := readNativeAL13State(t, ctx, scene)
	require.Equal(t, before.factors, afterUpdate.factors)
	require.Equal(t, before.sessions, afterUpdate.sessions)
	require.Equal(t, before.cutoffs, afterUpdate.cutoffs)
	require.Equal(t, before.journalRows+1, afterUpdate.journalRows)
	require.Equal(t, before.updateAudits+1, afterUpdate.updateAudits)
	require.Equal(t, before.resetAudits, afterUpdate.resetAudits)
	for _, replica := range replicas {
		checkNativeAL13Bearer(t, ctx, replica, scene.target, targetBearer)
	}

	reset := scene.mutate(t, b, a, http.MethodPost, path+":resetSecondFactor", struct{}{})
	require.NotEqual(t, updated.ID, reset.ID)
	var resetMetadata iamv1.ResetSecondFactorMetadata
	resetUser := decodeNativeAL13Result(t, f.ridOperatorPrimary(t, reset), &resetMetadata)
	require.True(t, proto.Equal(&iamv1.ResetSecondFactorMetadata{UserId: scene.target, AccountId: f.tenantID}, &resetMetadata))
	require.True(t, proto.Equal(updatedUser, resetUser), "reset returns the exact User image committed by update")
	resetXID := requireNativeAL13ResetCommit(t, ctx, scene, reset.ID, canonical, published)
	require.NotEqual(t, updateXID, resetXID)

	afterReset := readNativeAL13State(t, ctx, scene)
	require.Equal(t, afterUpdate.user, afterReset.user)
	require.Equal(t, afterUpdate.journal, afterReset.journal)
	require.Equal(t, afterUpdate.journalRows, afterReset.journalRows)
	require.Equal(t, afterUpdate.sessions, afterReset.sessions)
	require.Equal(t, afterUpdate.updateAudits, afterReset.updateAudits)
	require.Equal(t, afterUpdate.resetAudits+1, afterReset.resetAudits)
	require.Zero(t, afterReset.activeFactors)
	require.Equal(t, updateXID, requireNativeAL13UpdateCommit(t, ctx, scene, updated.ID, canonical))

	revoked, cancelRevoked := context.WithTimeout(ctx, 20*time.Second)
	defer cancelRevoked()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		for _, replica := range replicas {
			code, err := replica.wire.JSON(revoked, http.MethodGet, "/iam/v1/me", targetBearer, nil, nil)
			assert.NoError(c, err)
			assert.Equal(c, http.StatusUnauthorized, code, "old target bearer via %s", replica.name)
		}
	}, 20*time.Second, 100*time.Millisecond)
	require.Less(t, time.Since(tokenObserved), 4*time.Minute, "the presented target token must still be within its configured lifetime")

	rid08Write(t, f.session.Root, "access-label-user-al13-observations", map[string]any{
		"schema_version": 1, "scenario": "user-access-label-and-second-factor-reset",
		"binary_sha256": f.session.BinarySHA256, "migrator_sha256": nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR")),
		"replicas":             []nativeAccessLabelReplicaObservation{a.observation(t), b.observation(t)},
		"publication_revision": published.Revision, "publication_digest": published.Digest,
		"update_operation": updated.ID, "update_xid": updateXID, "reset_operation": reset.ID, "reset_xid": resetXID,
		"update_writer": a.name, "update_operation_reader": b.name, "reset_writer": b.name, "reset_operation_reader": a.name,
		"update_preserved_factor_and_sessions": true, "reset_preserved_user_and_journal": true,
		"old_target_token_rejected_on_both_replicas": true,
	})
}

func seedNativeAL13Target(t *testing.T, f *installationNativeWorld) *ceremonyWorld {
	t.Helper()
	ctx, pool := f.given.ctx, f.given.pool
	uid := ids.NewID(domain.PrefixUser)
	person := &ceremonyWorld{
		t: t, id: "user-al13-target", ctx: ctx, pool: pool, user: domain.UserID(uid),
		email: uid + "@example.test", logs: &lockedBuffer{}, clientAudiences: []string{"https://kaname.local"},
	}
	seedNativeAccessLabelAccountFacts(t, f)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, `INSERT INTO kaname.users(id,account_id,external_id,email,display_name,invite_status,email_verified_at,labels)
		VALUES($1,$2,$1,$3,'AL-13 target','ACTIVE',clock_timestamp(),'{"team":"blue"}')`, uid, f.tenantID, person.email)
	require.NoError(t, err)
	activewayin.Seed(t, ctx, tx)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
		{User: "account:" + f.tenantID, Relation: "account", Object: "iam_user:" + uid},
	}))
	require.NoError(t, tx.Commit(ctx))
	var member bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.memberships
		WHERE user_id=$1 AND account_id=$2 AND state='ACTIVE')`, uid, f.tenantID).Scan(&member))
	require.True(t, member)
	verifier, err := domain.NewLoginVerifier("AL-13 fixture")
	require.NoError(t, err)
	methods := kanamepg.NewLoginMethodRepo(pool)
	for _, kind := range []domain.LoginMethodKind{domain.LoginMethodTOTP, domain.LoginMethodLookupSecret} {
		_, err := methods.Create(ctx, domain.LoginMethod{UserID: person.user, Kind: kind, State: domain.LoginMethodStateActive, Verifier: verifier})
		require.NoError(t, err)
	}
	person.session = person.seedSession("2")
	person.ic1 = person.seedClient(person.id, domain.InteractiveClientActive, []string{lineA1R})
	return person
}

func checkNativeAL13Bearer(t *testing.T, ctx context.Context, replica *nativeAccessLabelReplica, target, bearer string) {
	t.Helper()
	var me struct {
		UserID  string `json:"userId"`
		Subject string `json:"subject"`
	}
	code, err := replica.wire.JSON(ctx, http.MethodGet, "/iam/v1/me", bearer, nil, &me)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, "target bearer via %s", replica.name)
	require.Equal(t, target, me.UserID)
	require.Equal(t, "user:"+target, me.Subject)
}

func decodeNativeAL13Result(t *testing.T, op installruntime.Operation, metadata proto.Message) *iamv1.User {
	t.Helper()
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	var response, md anypb.Any
	require.NoError(t, protojson.Unmarshal(op.Response, &response))
	require.NoError(t, protojson.Unmarshal(op.Metadata, &md))
	var user iamv1.User
	require.NoError(t, response.UnmarshalTo(&user))
	require.NoError(t, md.UnmarshalTo(metadata))
	return &user
}

func readNativeAL13User(t *testing.T, ctx context.Context, owner *kanamepg.Repository, target domain.UserID, result *iamv1.User) *anypb.Any {
	t.Helper()
	reader, err := owner.Reader(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, reader.Rollback(context.WithoutCancel(ctx))) }()
	row, err := reader.Users().Get(ctx, target)
	require.NoError(t, err)
	response, err := toproto.MarshalUserOperationResponse(row)
	require.NoError(t, err)
	var actual iamv1.User
	require.NoError(t, response.UnmarshalTo(&actual))
	require.True(t, proto.Equal(result, &actual), "the public Operation response describes the committed User")
	return response
}

func installNativeAL13AuditInsertObserver(t *testing.T, ctx context.Context, owner *pgxpool.Pool) {
	t.Helper()
	// The live shipper updates audit delivery state as soon as the insert commits.
	// Observe the original tuple in its writer transaction, in this test's own database.
	_, err := owner.Exec(ctx, `CREATE SCHEMA native_al13_audit;
		CREATE TABLE native_al13_audit.inserts (id text PRIMARY KEY, event_type text NOT NULL, insert_xid xid NOT NULL);
		CREATE FUNCTION native_al13_audit.observe_insert() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
		BEGIN
			INSERT INTO native_al13_audit.inserts (id,event_type,insert_xid)
			SELECT a.id,a.event_type,a.xmin FROM ONLY kaname.audit_outbox a WHERE a.id=NEW.id;
			RETURN NULL;
		END $$;
		REVOKE ALL ON FUNCTION native_al13_audit.observe_insert() FROM PUBLIC;
		CREATE TRIGGER native_al13_observe_audit_insert AFTER INSERT ON kaname.audit_outbox
		FOR EACH ROW WHEN (NEW.event_type IN ('iam.user.updated','iam.user.second_factor_reset'))
		EXECUTE FUNCTION native_al13_audit.observe_insert()`)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := owner.Exec(cleanup, `DROP TRIGGER native_al13_observe_audit_insert ON kaname.audit_outbox;
			DROP FUNCTION native_al13_audit.observe_insert();
			DROP TABLE native_al13_audit.inserts;
			DROP SCHEMA native_al13_audit`)
		require.NoError(t, err)
	})
}

type nativeAL13State struct {
	user, journal, factors, sessions, cutoffs                           string
	activeFactors, liveSessions, journalRows, updateAudits, resetAudits int
}

func readNativeAL13State(t *testing.T, ctx context.Context, s nativeUserLabelScene) nativeAL13State {
	t.Helper()
	var state nativeAL13State
	// Fingerprint session and method records without returning authenticators or bearer digests.
	require.NoError(t, s.world.given.pool.QueryRow(ctx, `SELECT
		encode(sha256(convert_to(jsonb_build_array(u.xmin::text,u.ctid::text,to_jsonb(u))::text,'UTF8')),'hex'),
		(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(to_jsonb(j) ORDER BY j.sequence_no),'[]')::text,'UTF8')),'hex')
		 FROM ONLY kaname.resource_journal j WHERE j.resource_kind='iam_user' AND j.resource_id=u.id),
		(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(to_jsonb(m) ORDER BY m.kind),'[]')::text,'UTF8')),'hex')
		 FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id),
		(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]')::text,'UTF8')),'hex')
		 FROM ONLY kaname.human_sessions s WHERE s.user_id=u.id),
		jsonb_build_array((SELECT to_jsonb(c) FROM ONLY kaname.user_token_revocations c WHERE c.user_id=u.id),
		                  (SELECT to_jsonb(m) FROM ONLY kaname.minted_token_revocations m WHERE m.subject=u.id))::text,
		(SELECT count(*) FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.state='active' AND m.kind IN ('totp','lookup_secret')),
		(SELECT count(*) FROM ONLY kaname.human_sessions s WHERE s.user_id=u.id AND s.ended_at IS NULL AND s.expires_at>clock_timestamp()),
		(SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.resource_kind='iam_user' AND j.resource_id=u.id),
		(SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.user.updated' AND a.event_payload->>'resource_id'=u.id),
		(SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.user.second_factor_reset' AND a.event_payload->>'user_id'=u.id)
		FROM ONLY kaname.users u WHERE u.id=$1`, s.target).Scan(&state.user, &state.journal, &state.factors, &state.sessions, &state.cutoffs,
		&state.activeFactors, &state.liveSessions, &state.journalRows, &state.updateAudits, &state.resetAudits))
	return state
}

func requireNativeAL13UpdateCommit(t *testing.T, ctx context.Context, s nativeUserLabelScene, operation string, response *anypb.Any) string {
	t.Helper()
	var xid, userXID string
	var signedUpdate, successful, actorAccount, storedResult bool
	var journalRows, auditRows int
	require.NoError(t, s.world.given.pool.QueryRow(ctx, `SELECT o.xmin::text,u.xmin::text,
		(o.user_access_labels AND NOT o.signed_second_factor_reset
		 AND o.second_factor_reset_audit_id IS NULL AND o.second_factor_reset_full_pin IS NULL) IS TRUE,
		o.done AND o.error_code IS NULL AND o.error_message IS NULL AND o.error_details IS NULL,
		(o.principal_type='user' AND o.principal_id=$3 AND o.created_by=$3 AND o.account_id=$4) IS TRUE,
		(o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UpdateUserMetadata'
		 AND o.response_type=$5 AND o.response_data=$6) IS TRUE,
		(SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.xmin=o.xmin AND j.resource_id=u.id
			AND j.resource_kind='iam_user' AND j.event_type='UPDATED'
			AND j.scope=jsonb_build_array(jsonb_build_object('type','account','id',$4::text))
			AND j.payload=jsonb_build_object('id',u.id)),
		(SELECT count(*) FROM ONLY kaname.audit_outbox a
			JOIN native_al13_audit.inserts i ON i.id=a.id AND i.event_type=a.event_type
			WHERE i.insert_xid=o.xmin AND a.event_type='iam.user.updated'
			AND a.tenant_account_id=$4 AND a.event_payload=jsonb_build_object('actor',$3::text,'resource_type','user',
			   'resource_id',u.id,'account_id',$4::text,'changed_fields','["labels","access_labels"]'::jsonb))
		FROM ONLY kaname.operations o JOIN ONLY kaname.users u ON u.id=o.resource_id
		WHERE o.id=$1 AND u.id=$2`, operation, s.target, s.world.operator.UserID(), s.world.tenantID,
		response.TypeUrl, response.Value).Scan(&xid, &userXID, &signedUpdate, &successful, &actorAccount, &storedResult,
		&journalRows, &auditRows))
	require.True(t, signedUpdate, "stored Operation marks a signed User metadata update")
	require.True(t, successful, "stored update Operation completed successfully")
	require.True(t, actorAccount, "stored update Operation identifies the actor and account")
	require.True(t, storedResult, "stored update Operation has typed metadata and the canonical User response")
	require.Equal(t, xid, userXID, "User update and Operation completion share a transaction")
	require.Equal(t, 1, journalRows, "update transaction writes one matching account-scoped User journal entry")
	require.Equal(t, 1, auditRows, "update transaction inserts one matching User audit entry")
	return xid
}

func requireNativeAL13ResetCommit(t *testing.T, ctx context.Context, s nativeUserLabelScene, operation string, response *anypb.Any, published kanamepg.PublicationAuthorityBundle) string {
	t.Helper()
	identity := published.Bundle.Identity()
	var xid string
	var signedReset, successful, actorAccount, storedResult, publicationPin, factorsRemoved bool
	var auditRows, firstCutoffs, mintedCutoffs int
	require.NoError(t, s.world.given.pool.QueryRow(ctx, `SELECT o.xmin::text,
		(o.signed_second_factor_reset AND NOT o.user_access_labels) IS TRUE,
		o.done AND o.error_code IS NULL AND o.error_message IS NULL AND o.error_details IS NULL,
		(o.principal_type='user' AND o.principal_id=$3 AND o.created_by=$3 AND o.account_id=$4) IS TRUE,
		(o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.ResetSecondFactorMetadata'
		 AND o.response_type=$5 AND o.response_data=$6) IS TRUE,
		(o.second_factor_reset_full_pin=jsonb_build_array($7::text,$8::text,$9::text,$10::bigint,$11::text)) IS TRUE,
		(SELECT count(*) FROM ONLY kaname.audit_outbox a
			JOIN native_al13_audit.inserts i ON i.id=a.id AND i.event_type=a.event_type
			WHERE a.id=o.second_factor_reset_audit_id AND i.insert_xid=o.xmin AND a.created_at=o.modified_at
			AND a.event_type='iam.user.second_factor_reset' AND a.tenant_account_id=$4
			AND a.event_payload=jsonb_build_object('actor',$3::text,'user_id',o.resource_id,'reason','second-factor-reset')),
		(SELECT count(*) FROM ONLY kaname.user_token_revocations c WHERE c.user_id=o.resource_id
			AND c.xmin=o.xmin AND c.revoke_before=o.modified_at AND c.reason='second-factor-reset' AND c.revoked_by_user_id=$3),
		(SELECT count(*) FROM ONLY kaname.minted_token_revocations m WHERE m.subject=o.resource_id
			AND m.xmin=o.xmin AND m.revoke_before=o.modified_at AND m.reason='second-factor-reset' AND m.revoked_by=$3),
		NOT EXISTS(SELECT FROM ONLY kaname.user_login_methods l WHERE l.user_id=o.resource_id AND l.kind IN ('totp','lookup_secret'))
		FROM ONLY kaname.operations o
		WHERE o.id=$1 AND o.resource_id=$2`, operation, s.target, s.world.operator.UserID(), s.world.tenantID,
		response.TypeUrl, response.Value, identity.ModelID, identity.CatalogID, identity.ProjectorVersion,
		published.Revision, published.Digest).Scan(&xid, &signedReset, &successful, &actorAccount, &storedResult, &publicationPin,
		&auditRows, &firstCutoffs, &mintedCutoffs, &factorsRemoved))
	require.True(t, signedReset, "stored Operation marks a signed second factor reset")
	require.True(t, successful, "stored reset Operation completed successfully")
	require.True(t, actorAccount, "stored reset Operation identifies the actor and account")
	require.True(t, storedResult, "stored reset Operation has typed metadata and the canonical User response")
	require.True(t, publicationPin, "reset Operation pins the published authority bundle")
	require.Equal(t, 1, auditRows, "reset transaction inserts the matching audit at the Operation decision time")
	require.Equal(t, 1, firstCutoffs, "reset transaction writes the user token cutoff at the Operation decision time")
	require.Equal(t, 1, mintedCutoffs, "reset transaction writes the minted token cutoff at the Operation decision time")
	require.True(t, factorsRemoved, "the reset removed both types of second factor")
	return xid
}
