// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFullPreparedCRUDDeleteGrantDeadlineAtCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, command := range []string{"project.delete", "service_account.delete"} {
		t.Run(command, func(t *testing.T) {
			for _, trial := range []struct {
				name    string
				seconds int
				expire  bool
			}{
				{name: "expires_at_commit", seconds: 10, expire: true},
				{name: "live_at_commit", seconds: 3600},
			} {
				t.Run(trial.name, func(t *testing.T) {
					testFullPreparedCRUDDeleteGrantDeadline(t, command, trial.seconds, trial.expire)
				})
			}
		})
	}
}

// Keep the concrete Full writer in this test. The original, confirmed
// login reaches the real operation result update in the deleting transaction.
func TestOperationTarget_FullDeleteExpiresAfterResult(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, kind := range []string{"project.delete", "service_account.delete"} {
		t.Run(kind, func(t *testing.T) {
			w := sevenCRUDPublicFixture(t, kind, "", func(w *sevenCRUDPublicWorld) {
				tag, err := w.r.admin.Exec(w.r.ctx, `UPDATE ONLY kaname.access_bindings
 SET expires_at=clock_timestamp()+interval '10 seconds' WHERE id=$1 AND status='ACTIVE'`, w.authorityBinding)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			})
			client := globalOperationLogin(t, w.ctx, w.r.admin, w.r.runtime, w.actor, "wh96")
			repo, err := kanamepg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
			require.NoError(t, err)
			// A nontransactional sequence witnesses a successful result inside
			// the transaction even when the final decision rolls it back.
			_, err = w.r.admin.Exec(w.ctx, `CREATE SEQUENCE kaname.test_delete_grant_result;
 CREATE TABLE kaname.test_delete_grant_clock(deadline timestamptz NOT NULL);
 CREATE FUNCTION kaname.test_delete_grant_wait() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 DECLARE until_time timestamptz;
 BEGIN
  SELECT deadline INTO STRICT until_time FROM ONLY kaname.test_delete_grant_clock;
  IF clock_timestamp()<until_time THEN
   PERFORM nextval('kaname.test_delete_grant_result'::regclass);
   PERFORM pg_sleep(greatest(0,extract(epoch FROM until_time-clock_timestamp()))::double precision);
  END IF;
  RETURN NULL;
 END $$;
 CREATE TRIGGER zz_test_delete_grant_wait AFTER UPDATE OF done ON kaname.operations
 FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL
   AND NEW.response_type='type.googleapis.com/google.protobuf.Empty'
   AND NEW.metadata_type IN ('type.googleapis.com/kaname.cloud.iam.v1.DeleteProjectMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteServiceAccountMetadata'))
 EXECUTE FUNCTION kaname.test_delete_grant_wait()`)
			require.NoError(t, err)
			_, err = w.r.admin.Exec(w.ctx, `INSERT INTO kaname.test_delete_grant_clock
 SELECT expires_at FROM ONLY kaname.access_bindings WHERE id=$1`, w.authorityBinding)
			require.NoError(t, err)
			before := sevenCRUDSnapshot(t, w)
			var pending *operations.Operation
			if kind == "project.delete" {
				pending, err = projectapp.NewDeleteProjectUseCase(w.full, repo).WithProjectDeleteWriter(w.factory).Execute(client, w.project.ID)
			} else {
				pending, err = saapp.NewDeleteServiceAccountUseCase(w.full, repo).WithServiceAccountDeleteWriter(w.factory).Execute(client, w.sa.ID)
			}
			require.NoError(t, err)
			require.NotNil(t, pending)
			result := awaitOperation(t, w.ctx, repo, pending.ID)
			var reached bool
			require.NoError(t, w.r.admin.QueryRow(w.ctx, "SELECT is_called AND last_value=1 FROM kaname.test_delete_grant_result").Scan(&reached))
			require.True(t, reached)
			require.EqualValues(t, codes.PermissionDenied, result.Error.GetCode(), "%v", result.Error)
			require.Nil(t, result.Response)
			require.Equal(t, before, sevenCRUDSnapshot(t, w))
		})
	}
}

func testFullPreparedCRUDDeleteGrantDeadline(t *testing.T, command string, seconds int, expire bool) {
	t.Helper()
	var expires time.Time
	w := sevenCRUDPublicFixture(t, command, "", func(w *sevenCRUDPublicWorld) {
		require.NotEmpty(t, w.authorityBinding)
		require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `UPDATE kaname.access_bindings
	SET expires_at=clock_timestamp()+make_interval(secs => $2::double precision)
	WHERE id=$1 AND status='ACTIVE' AND revoked_at IS NULL
	RETURNING expires_at`, string(w.authorityBinding), float64(seconds)).Scan(&expires))
	})
	require.NotEqual(t, w.owner, w.actor)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_subjects
	WHERE subject_type='user' AND subject_id=$1`, w.actor))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.cluster_admin_grants
	WHERE subject_type='user' AND subject_id=$1`, w.actor))

	factory := &crudDeleteDeadlineFactory{
		CRUDWriters: w.factory,
		openResults: make(chan error, 4),
		atCommit:    make(chan error, 4),
		allowCommit: make(chan struct{}),
		stop:        make(chan struct{}),
		committed:   make(chan error, 4),
	}
	defer close(factory.stop)
	ctx := declarerCtx(w.ctx, w.actor)
	var id, kind, dotted, audit string
	var pending *operations.Operation
	var err error
	if command == "project.delete" {
		id, kind, dotted, audit = string(w.project.ID), "project", "iam.project", "iam.project.deleted"
	} else {
		id, kind, dotted, audit = string(w.sa.ID), "iam_service_account", "iam.serviceAccount", "iam.service_account.deleted"
	}
	subject, object := "user:"+w.actor, kind+":"+id
	account := "account:" + w.r.a
	sevenCRUDFact(t, w, account, "account", object, true)
	before := sevenCRUDSnapshot(t, w)
	if command == "project.delete" {
		pending, err = projectapp.NewDeleteProjectUseCase(w.full, w.ops).WithProjectDeleteWriter(factory).Execute(ctx, w.project.ID)
	} else {
		pending, err = saapp.NewDeleteServiceAccountUseCase(w.full, w.ops).WithServiceAccountDeleteWriter(factory).Execute(ctx, w.sa.ID)
	}
	require.NoError(t, err)
	require.NotNil(t, pending)

	select {
	case readErr := <-factory.atCommit:
		require.ErrorIs(t, readErr, iamerr.ErrNotFound, "тело уже удалило строку в writer-транзакции")
	case <-time.After(5 * time.Second):
		t.Fatal("Full prepared writer не дошёл до commit")
	}
	var live bool
	require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, expires).Scan(&live))
	require.True(t, live, "выдача ещё действует после исполнения тела")
	sevenCRUDFact(t, w, account, "account", object, true)
	require.Equal(t, before, sevenCRUDSnapshot(t, w), "до commit изменения снаружи не видны")

	if expire {
		waitCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		_, waitErr := w.r.admin.Exec(waitCtx, `SELECT pg_sleep(greatest(0, extract(epoch FROM ($1::timestamptz-clock_timestamp())))::double precision)`, expires)
		cancel()
		require.NoError(t, waitErr)
		var elapsed bool
		require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT clock_timestamp() >= $1::timestamptz`, expires).Scan(&elapsed))
		require.True(t, elapsed, "срок истёк до вызова настоящего commit")
		allowed, checkErr := w.door.Check(ctx, subject, "v_delete", object)
		require.NoError(t, checkErr)
		require.False(t, allowed, "сохранённая выдача больше не даёт v_delete")
	}
	close(factory.allowCommit)

	wantCode, wantOpens := codes.OK, 1
	if expire {
		wantCode, wantOpens = codes.PermissionDenied, 2
	}
	done := sevenCRUDResult(t, w, pending, nil, wantCode)
	require.Len(t, factory.openResults, wantOpens)
	require.NoError(t, <-factory.openResults)
	require.Len(t, factory.committed, 1)
	commitErr := <-factory.committed
	if expire {
		require.ErrorIs(t, commitErr, iamerr.ErrAborted)
		require.ErrorIs(t, <-factory.openResults, iamerr.ErrPermissionDenied, "retry заново проверяет уже истёкшую выдачу")
		require.Nil(t, done.Response)
		require.Equal(t, before, sevenCRUDSnapshot(t, w), "объект, факты, выдачи, журнал и outbox откатились")
		return
	}

	require.NoError(t, commitErr)
	if command == "project.delete" {
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, id))
	} else {
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, id))
	}
	sevenCRUDCommitted(t, w, audit, kind, dotted, id)
}

// Wrap only the commit boundary of the actual Full writer. The embedded
// factory still owns the prepared executor and its retry budget.
type crudDeleteDeadlineFactory struct {
	*kanamepg.CRUDWriters
	openResults chan error
	atCommit    chan error
	allowCommit chan struct{}
	stop        chan struct{}
	committed   chan error
}

func (f *crudDeleteDeadlineFactory) ProjectDeleteWriter(ctx context.Context, id domain.ProjectID, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	w, err := f.CRUDWriters.ProjectDeleteWriter(ctx, id, actor)
	return f.observe(w, err, func(ctx context.Context) error {
		_, err := w.Projects().Get(ctx, id)
		return err
	})
}

func (f *crudDeleteDeadlineFactory) ServiceAccountDeleteWriter(ctx context.Context, id domain.ServiceAccountID, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	w, err := f.CRUDWriters.ServiceAccountDeleteWriter(ctx, id, actor)
	return f.observe(w, err, func(ctx context.Context) error {
		_, err := w.ServiceAccounts().Get(ctx, id)
		return err
	})
}

func (f *crudDeleteDeadlineFactory) observe(w kaname.SemanticAuthorityWriter, err error, readDeleted func(context.Context) error) (kaname.SemanticAuthorityWriter, error) {
	f.openResults <- err
	if err != nil {
		return w, err
	}
	return &crudDeleteDeadlineWriter{SemanticAuthorityWriter: w, barrier: f, readDeleted: readDeleted}, nil
}

type crudDeleteDeadlineWriter struct {
	kaname.SemanticAuthorityWriter
	barrier     *crudDeleteDeadlineFactory
	readDeleted func(context.Context) error
}

func (w *crudDeleteDeadlineWriter) Commit(ctx context.Context) error {
	readErr := w.readDeleted(ctx)
	select {
	case w.barrier.atCommit <- readErr:
	case <-w.barrier.stop:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-w.barrier.allowCommit:
	case <-w.barrier.stop:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
	err := w.SemanticAuthorityWriter.Commit(ctx)
	w.barrier.committed <- err
	return err
}
