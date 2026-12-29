// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorityRuntimeLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and psql")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	owner, err := pgx.Connect(ctx, dsn)
	requireRuntimeLifecycleOK(t, err, "connect to the test database")
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	var serverVersion int
	requireRuntimeLifecycleOK(t, owner.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).
		Scan(&serverVersion), "read the PostgreSQL version")
	require.Equal(t, 16, serverVersion/10000)

	role := "aa_runtime_" + ids.NewID("rol")
	identifier := pgx.Identifier{role}.Sanitize()
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var exists bool
		err := owner.QueryRow(cleanup, `SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists)
		requireRuntimeLifecycleOK(t, err, "check whether the synthetic runtime role needs cleanup")
		if exists {
			_, err = owner.Exec(cleanup, "DROP OWNED BY "+identifier+"; DROP ROLE "+identifier)
			requireRuntimeLifecycleOK(t, err, "remove the synthetic runtime role and its grants")
		}
	})
	readGrant := func(t *testing.T) (oid uint32, canReadVersion bool) {
		t.Helper()
		err := owner.QueryRow(ctx, `
			SELECT COALESCE(r.oid,0::oid),
			       COALESCE(has_column_privilege(r.oid,'public.goose_db_version','version_id','SELECT'),false)
			FROM (SELECT 1) AS fixture LEFT JOIN pg_roles r ON r.rolname=$1`, role).Scan(&oid, &canReadVersion)
		requireRuntimeLifecycleOK(t, err, "inspect the synthetic runtime role and schema-version grant")
		return oid, canReadVersion
	}

	var originalOID uint32
	if !t.Run("fresh", func(t *testing.T) {
		holder, err := pgx.Connect(ctx, dsn)
		requireRuntimeLifecycleOK(t, err, "connect the shared AUTH participant")
		defer func() { _ = holder.Close(context.Background()) }()
		runAuthorityRuntimeBootstrap(t, ctx, dsn, role, owner, holder, func(t *testing.T) {
			oid, canReadVersion := readGrant(t)
			require.True(t, oid == 0, "the runtime role must still be absent")
			require.False(t, canReadVersion)
		})
		oid, canReadVersion := readGrant(t)
		require.True(t, oid != 0, "the bootstrap must create the runtime role")
		require.True(t, canReadVersion, "the bootstrap must issue the schema-version grant")
		originalOID = oid
	}) {
		return
	}

	runtimeConfig := owner.Config()
	runtimeConfig.User = role
	runtimeConfig.Password = ids.NewID("pwd")
	// The production bootstrap leaves the password to the operator. Set it
	// only for this synthetic LOGIN, after verifying the role was created.
	var setPassword string
	err = owner.QueryRow(ctx, `SELECT format('ALTER ROLE %I PASSWORD %L',$1::text,$2::text)`,
		role, runtimeConfig.Password).Scan(&setPassword)
	requireRuntimeLifecycleOK(t, err, "prepare the synthetic runtime LOGIN")
	_, err = owner.Exec(ctx, setPassword)
	requireRuntimeLifecycleOK(t, err, "enable the synthetic runtime LOGIN")
	runtime, err := pgx.ConnectConfig(ctx, runtimeConfig)
	requireRuntimeLifecycleOK(t, err, "connect using the granted runtime LOGIN")
	defer func() { _ = runtime.Close(context.Background()) }()
	checkReadiness := schemaguard.CheckFromFS(migrations.FS, schemaguard.PgxVersionReader(runtime))
	requireRuntimeLifecycleOK(t, checkReadiness(ctx), "readiness must work after the fresh grant")

	t.Run("existing", func(t *testing.T) {
		// Model a grant that needs refreshing during an update. Keep the same
		// runtime LOGIN and connection open across the repeat bootstrap.
		_, err := owner.Exec(ctx, "REVOKE SELECT (version_id) ON public.goose_db_version FROM "+identifier)
		requireRuntimeLifecycleOK(t, err, "prepare a missing schema-version grant for the repeat bootstrap")
		oid, canReadVersion := readGrant(t)
		require.True(t, oid == originalOID, "the existing runtime role must remain in place")
		require.False(t, canReadVersion, "the missing grant must be observable before the repeat bootstrap")

		runAuthorityRuntimeBootstrap(t, ctx, dsn, role, owner, runtime, func(t *testing.T) {
			oid, canReadVersion := readGrant(t)
			require.True(t, oid == originalOID, "the runtime role must remain in place while bootstrap waits")
			require.False(t, canReadVersion, "the missing grant must stay absent while bootstrap waits")
		})
		oid, canReadVersion = readGrant(t)
		require.True(t, oid == originalOID, "the repeat bootstrap must retain the existing runtime role")
		require.True(t, canReadVersion, "the repeat bootstrap must restore the missing schema-version grant")
		requireRuntimeLifecycleOK(t, checkReadiness(ctx), "readiness must resume on the existing runtime connection")
	})
}

func runAuthorityRuntimeBootstrap(t *testing.T, ctx context.Context, dsn, role string, observer, holder *pgx.Conn, whileBlocked func(*testing.T)) {
	t.Helper()
	writer, err := holder.Begin(ctx)
	requireRuntimeLifecycleOK(t, err, "begin the shared AUTH transaction")
	defer func() { _ = writer.Rollback(ctx) }()
	_, err = writer.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared(1262569283,0)`)
	requireRuntimeLifecycleOK(t, err, "hold shared AUTH")

	endpoint, err := url.Parse(dsn)
	requireRuntimeLifecycleOK(t, err, "parse the test fixture endpoint")
	password, ok := endpoint.User.Password()
	require.True(t, ok, "the fixture supplies its own password")
	migrationRole := endpoint.User.Username()
	endpoint.User = url.User(migrationRole)
	application := "aa_bootstrap_" + ids.NewID("app")

	processCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// The fixture password travels through libpq's standard environment
	// parameter. Leave process output disconnected so SQL errors cannot log it.
	command := exec.CommandContext(processCtx, "psql", "-X", "--no-password", "--dbname", endpoint.String(),
		"-v", "runtime_role="+role, "-v", "migration_role="+migrationRole,
		"-f", "../../../../deploy/sql/authority-runtime-role.sql")
	command.Env = append(os.Environ(), "PGPASSWORD="+password, "PGAPPNAME="+application)
	requireRuntimeLifecycleOK(t, command.Start(), "start the runtime bootstrap with psql")
	done := make(chan struct{})
	var commandErr error
	go func() {
		commandErr = command.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waiting bool
		err := observer.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid
			  WHERE a.application_name=$1 AND a.datname=current_database()
			    AND a.backend_xid IS NULL
			    AND l.locktype='advisory' AND l.classid=1262569283 AND l.objid=0 AND l.objsubid=2
			    AND l.mode='ExclusiveLock' AND NOT l.granted
			    AND pg_blocking_pids(a.pid)=ARRAY[$2::int]
			)`, application, int32(holder.PgConn().PID())).Scan(&waiting)
		require.True(c, err == nil, "observe the bootstrap backend")
		require.True(c, waiting, "the bootstrap must wait for this participant before writing to the catalog")
	}, 5*time.Second, 10*time.Millisecond)
	whileBlocked(t)

	requireRuntimeLifecycleOK(t, writer.Commit(ctx), "release shared AUTH")
	<-done
	requireRuntimeLifecycleOK(t, commandErr, "commit the runtime bootstrap")
}

func requireRuntimeLifecycleOK(t *testing.T, err error, action string) {
	t.Helper()
	if err == nil {
		return
	}
	var sqlErr *pgconn.PgError
	if errors.As(err, &sqlErr) {
		t.Fatalf("%s failed (SQLSTATE %s)", action, sqlErr.Code)
	}
	t.Fatalf("%s failed", action)
}
