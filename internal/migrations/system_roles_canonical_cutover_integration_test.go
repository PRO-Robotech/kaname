// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/listnarrow/narrowtest"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/subscription"
	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/subscriptionjournal"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iampgtest"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	systemRoleCutoverPredecessor int64 = 20261203100002
	systemRoleCutoverVersion     int64 = 20261214090000
)

func TestSystemRolesCanonicalCutover(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}

	t.Run("fresh_installation", func(t *testing.T) {
		db, provider, dsn := systemRoleCutoverPredecessorDB(t)
		ctx := t.Context()
		var journalHead int64
		require.NoError(t, db.QueryRowContext(ctx, `SELECT coalesce(max(sequence_no), 0) FROM kaname.resource_journal`).Scan(&journalHead))
		journalHistory := func(t *testing.T) []string {
			t.Helper()
			return queryStrings(t, db, `SELECT to_jsonb(j)::text FROM kaname.resource_journal j
				WHERE j.sequence_no <= $1`, journalHead)
		}
		historyBefore := journalHistory(t)
		require.NotEmpty(t, historyBefore, "предшествующий срез журнала должен содержать события")

		var expectedEvents, oldIDs []string
		roles := []struct{ name, canonical string }{
			{domain.SystemAdminRoleName, domain.SystemAdminRoleID},
			{domain.SystemViewerRoleName, domain.SystemViewerRoleID},
		}
		for _, role := range roles {
			require.True(t, ids.HasKnownPrefix(role.canonical))
			var oldID string
			require.NoError(t, db.QueryRowContext(ctx, `SELECT id FROM kaname.roles WHERE name = $1`, role.name).Scan(&oldID))
			require.False(t, ids.HasKnownPrefix(oldID))
			oldIDs = append(oldIDs, oldID)
			expectedEvents = append(expectedEvents, "iam_role:"+role.canonical+":CREATED",
				"iam_role:"+role.canonical+":UPDATED", "iam_role:"+oldID+":DELETED")
		}
		var otherRoleCount int
		otherRolesErr := db.QueryRowContext(ctx, `SELECT count(*) FROM kaname.roles WHERE id NOT IN ($1, $2)`,
			oldIDs[0], oldIDs[1]).Scan(&otherRoleCount)
		roleImages := func(t *testing.T) []string {
			t.Helper()
			return queryStrings(t, db, `SELECT (to_jsonb(r) - 'id')::text
				FROM kaname.roles r WHERE r.name IN ($1, $2)`,
				domain.SystemAdminRoleName, domain.SystemViewerRoleName)
		}
		bindingsAndQueues := func(t *testing.T) []string {
			t.Helper()
			return queryStrings(t, db, `
				SELECT 'binding:' || (b.*)::text FROM kaname.access_bindings b
				UNION ALL SELECT 'fga:' || (o.*)::text FROM kaname.fga_outbox o
				UNION ALL SELECT 'subject:' || (o.*)::text FROM kaname.subject_change_outbox o
				UNION ALL SELECT 'audit:' || (o.*)::text FROM kaname.audit_outbox o`)
		}
		rolesBefore, bindingsAndQueuesBefore := roleImages(t), bindingsAndQueues(t)
		gate, err := subscriptionjournal.ProjectGate()
		require.NoError(t, err)
		// The isolated fixture tests cursor replay and owner mapping. Subscriber
		// authorization is outside SRCI-12 and remains a separate contract.
		journal, err := subscription.NewServer(subscription.Config{
			Journal: subscriptionjournal.Journal(), DSN: dsn, ProjectGate: gate,
			Narrower:   narrowtest.Allowing(oldIDs[0], oldIDs[1], domain.SystemAdminRoleID, domain.SystemViewerRoleID),
			MaxStreams: 1, StreamBudget: 10 * time.Second, IdlePoll: 50 * time.Millisecond,
		})
		require.NoError(t, err)
		before, _ := readSystemRoleCutoverJournal(t, journal, &subscriptionv1.SubscriptionRequest{
			Start: &subscriptionv1.SubscriptionRequest_Anchor{Anchor: subscriptionv1.SubscriptionAnchor_CURRENT_END},
		}, 0)

		changePool, err := pgxpool.New(ctx, dsn)
		require.NoError(t, err)
		t.Cleanup(changePool.Close)
		changeRepo := kanamepg.NewSubjectChangeRepo(changePool, nil)
		changeReader := internaliamapp.NewHandler(nil, nil).
			WithSubjectChange(service.NewSubjectChangeService(changeRepo))
		beforeChanges, beforeChangesErr := changeReader.PollSubjectChanges(ctx, &iamv1.PollSubjectChangesRequest{})

		beforeCensus := iampgtest.SnapshotKanameJSONRows(t, db)
		_, err = provider.UpTo(ctx, systemRoleCutoverVersion)
		require.NoError(t, err)

		t.Run("SRCI-06_FullCatalogInventory", func(t *testing.T) {
			seedIDs := seededCutoverRoleIDs(t)
			roleIDs := make([]cutoverIDs, 0, len(roles))
			for idx, role := range roles {
				require.Equal(t, seedIDs[role.name], oldIDs[idx], role.name)
				roleIDs = append(roleIDs, cutoverIDs{old: oldIDs[idx], canonical: role.canonical})
			}
			assertRoleCutoverCensus(t, beforeCensus, iampgtest.SnapshotKanameJSONRows(t, db), roleIDs, journalHead, expectedEvents)
		})

		t.Run("SRCI-05", func(t *testing.T) {
			version, err := provider.GetDBVersion(t.Context())
			require.NoError(t, err)
			require.Equal(t, systemRoleCutoverVersion, version)
			require.Equal(t, rolesBefore, roleImages(t))
			require.ElementsMatch(t, []string{
				domain.SystemAdminRoleName + ":" + domain.SystemAdminRoleID,
				domain.SystemViewerRoleName + ":" + domain.SystemViewerRoleID,
			}, queryStrings(t, db, `SELECT name || ':' || id FROM kaname.roles WHERE name IN ($1, $2)`,
				domain.SystemAdminRoleName, domain.SystemViewerRoleName))
			require.Empty(t, queryStrings(t, db, `SELECT id FROM kaname.roles WHERE id IN ($1, $2)
				UNION ALL SELECT id FROM kaname.access_bindings WHERE role_id IN ($1, $2)`, oldIDs[0], oldIDs[1]))
			for _, id := range []string{domain.SystemAdminRoleID, domain.SystemViewerRoleID} {
				require.ElementsMatch(t, []string{"role:" + id, "carriers:role:" + id, "carrier_latch:role:" + id},
					queryStrings(t, db, `SELECT key FROM kaname.authority_policy_epoch
						WHERE key IN ('role:' || $1, 'carriers:role:' || $1, 'carrier_latch:role:' || $1)`, id))
			}
		})

		t.Run("SRCI-07_NoSubjectChangesOnCutover", func(t *testing.T) {
			require.NoError(t, beforeChangesErr, "cursor before cutover")
			require.NotNil(t, beforeChanges)
			afterChanges, err := changeReader.PollSubjectChanges(t.Context(), &iamv1.PollSubjectChangesRequest{
				SinceId: beforeChanges.GetHeadId(),
			})
			require.NoError(t, err, "resume after cutover")
			require.NotNil(t, afterChanges)
			require.Empty(t, afterChanges.GetChanges(), "role ID cutover must not publish subject changes")
			require.Equal(t, beforeChanges.GetHeadId(), afterChanges.GetHeadId(), "subject cursor stays at the same position")
			require.Equal(t, bindingsAndQueuesBefore, bindingsAndQueues(t))
		})

		t.Run("SRCI-12_ReplaysCanonicalRoleChanges", func(t *testing.T) {
			cursor, ok := pagetoken.DecodeSubscriptionPosition(before.GetPosition())
			require.True(t, ok)
			require.Equal(t, journalHead, cursor.Settled)
			require.Equal(t, historyBefore, journalHistory(t), "срез журнала до перехода должен остаться неизменным")
			var journalAfter int64
			require.NoError(t, db.QueryRowContext(t.Context(), `SELECT max(sequence_no) FROM kaname.resource_journal`).Scan(&journalAfter))
			resumed, events := readSystemRoleCutoverJournal(t, journal, &subscriptionv1.SubscriptionRequest{
				Start: &subscriptionv1.SubscriptionRequest_Position{Position: before.GetPosition()},
			}, len(expectedEvents))
			require.Equal(t, before.GetPosition(), resumed.GetPosition())
			lastPosition := journalHead
			delivered := make([]string, 0, len(events))
			for _, event := range events {
				position, ok := pagetoken.DecodeSubscriptionPosition(event.GetPosition())
				require.True(t, ok)
				require.Greater(t, position.Settled, lastPosition)
				lastPosition = position.Settled
				delivered = append(delivered, event.GetKind()+":"+event.GetResourceId()+":"+event.GetChange().String())
			}
			require.Equal(t, expectedEvents, delivered)
			require.Equal(t, journalAfter, lastPosition)
		})

		t.Run("SRCI-12b_NoUnrelatedJournalEvents", func(t *testing.T) {
			require.NoError(t, otherRolesErr)
			require.Positive(t, otherRoleCount, "the predecessor must include unrelated roles")
			require.Equal(t, historyBefore, journalHistory(t), "срез журнала до перехода должен остаться неизменным")
			var actualEvents string
			require.NoError(t, db.QueryRowContext(t.Context(), `
				SELECT coalesce(string_agg(resource_kind || ':' || resource_id || ':' || event_type,
					',' ORDER BY sequence_no), '')
				FROM kaname.resource_journal WHERE sequence_no > $1`, journalHead).Scan(&actualEvents))
			require.Equal(t, strings.Join(expectedEvents, ","), actualEvents)
		})

		t.Run("SRCI-10", func(t *testing.T) {
			beforeActivationOK := t.Run("before_activation", func(t *testing.T) {
				requireSystemRoleCutoverDownRefuses(t, db, provider)
			})
			t.Run("after_activation", func(t *testing.T) {
				if !beforeActivationOK {
					t.Skip("the first Down did not verify preservation of the same fixture")
				}
				openFullSystemRoleCutover(t, dsn)
				requireSystemRoleCutoverDownRefuses(t, db, provider)
			})
		})
	})

	t.Run("active_predecessor_refuses_without_changes", func(t *testing.T) {
		t.Run("SRCI-11", func(t *testing.T) {
			db, provider, dsn := systemRoleCutoverPredecessorDB(t)
			ctx := t.Context()
			roles := func() []string {
				return queryStrings(t, db, `SELECT to_jsonb(r)::text FROM kaname.roles r`)
			}
			beforeActivation := roles()
			openFullSystemRoleCutover(t, dsn)
			require.Equal(t, beforeActivation, roles())
			legacyRoleIDs := queryStrings(t, db, `SELECT id FROM kaname.roles WHERE name IN ($1, $2)`,
				domain.SystemAdminRoleName, domain.SystemViewerRoleName)
			require.Len(t, legacyRoleIDs, 2)
			for _, id := range legacyRoleIDs {
				require.False(t, ids.HasKnownPrefix(id), "expected a legacy ID before Up")
			}
			require.Empty(t, queryStrings(t, db, `SELECT id FROM kaname.roles WHERE id IN ($1, $2)`,
				domain.SystemAdminRoleID, domain.SystemViewerRoleID))
			versionBefore, err := provider.GetDBVersion(ctx)
			require.NoError(t, err)
			require.Equal(t, systemRoleCutoverPredecessor, versionBefore)
			beforeUp := iampgtest.SnapshotKanameRows(t, db)
			_, err = provider.UpTo(ctx, systemRoleCutoverVersion)
			requireSystemRoleCutoverRefusal(t, err, "system role ID cutover requires a fresh installation")
			version, err := provider.GetDBVersion(ctx)
			require.NoError(t, err)
			require.Equal(t, versionBefore, version)
			require.Equal(t, beforeUp, iampgtest.SnapshotKanameRows(t, db))
		})
	})
}

// Read the original role INSERTs using the same column/value parsing as the
// role-permission test. The existing name transition maps seed names to current names.
func requireSystemRoleCutoverDownRefuses(t *testing.T, db *sql.DB, provider *goose.Provider) {
	t.Helper()
	ctx := t.Context()
	versionBefore, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, systemRoleCutoverVersion, versionBefore)
	before := iampgtest.SnapshotKanameRows(t, db)
	_, err = provider.Down(ctx)
	requireSystemRoleCutoverRefusal(t, err, "system role ID cutover is irreversible; use a fresh installation")
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, versionBefore, version)
	require.Equal(t, before, iampgtest.SnapshotKanameRows(t, db))
}

func requireSystemRoleCutoverRefusal(t *testing.T, err error, message string) {
	t.Helper()
	var refusal *pgconn.PgError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "55000", refusal.Code)
	require.Equal(t, message, refusal.Message)
}

func systemRoleCutoverPredecessorDB(t *testing.T) (*sql.DB, *goose.Provider, string) {
	t.Helper()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = provider.UpTo(t.Context(), systemRoleCutoverPredecessor)
	require.NoError(t, err)
	return db, provider, dsn
}

func openFullSystemRoleCutover(t *testing.T, dsn string) {
	t.Helper()
	ctx := t.Context()
	owner, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	catalog, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, catalog, granteffect.ProjectorVersion)
	require.NoError(t, err)
	repo := kanamepg.New(owner, nil)
	require.NoError(t, repo.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, repo.ActivateFullAuthorityBundle(ctx, bundle))
	require.NoError(t, repo.ValidateFullAuthorityBundle(ctx, bundle))
}

// cutoverSubscriptionStream captures messages from the real read/mapping path.
type cutoverSubscriptionStream struct {
	subscriptionv1.InternalSubscriptionService_SubscribeServer
	ctx      context.Context
	cancel   context.CancelFunc
	limit    int
	messages []*subscriptionv1.SubscriptionMessage
}

func (s *cutoverSubscriptionStream) Context() context.Context { return s.ctx }

func (s *cutoverSubscriptionStream) Send(message *subscriptionv1.SubscriptionMessage) error {
	s.messages = append(s.messages, message)
	if len(s.messages) == s.limit {
		s.cancel()
	}
	return nil
}

func readSystemRoleCutoverJournal(t *testing.T, journal *subscription.Server, request *subscriptionv1.SubscriptionRequest, count int) (*subscriptionv1.SubscriptionOpened, []*subscriptionv1.SubscriptionEvent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(narrowtest.Caller(), 10*time.Second)
	defer cancel()
	stream := &cutoverSubscriptionStream{ctx: ctx, cancel: cancel, limit: 1 + count}
	require.NoError(t, journal.Subscribe(request, stream))
	require.Len(t, stream.messages, stream.limit)
	opened := stream.messages[0].GetOpened()
	require.NotNil(t, opened)
	events := make([]*subscriptionv1.SubscriptionEvent, 0, count)
	for _, message := range stream.messages[1:] {
		event := message.GetEvent()
		require.NotNil(t, event)
		events = append(events, event)
	}
	return opened, events
}
